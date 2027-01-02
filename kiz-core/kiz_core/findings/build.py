"""Turn raw scan data into dashboard findings (vulnerabilities, EoL, reboot pending).

A finding is one actionable thing on one asset. The dashboard merges findings that share
a `key` across assets (e.g. "activestorage 8.1.3.1" on 23 apps) into one row.

Inputs:
  host bundle: meta.json, os-release, trivy/os.json, trivy/app-<name>.json, apps/<name>/<version files>
  aws inventory: {"lambda": [...], "rds": [...], "ec2": [...]}
"""

from __future__ import annotations

import datetime as dt
import functools
import hashlib
import json
import re
import shlex
from pathlib import Path, PurePosixPath

from .. import sources
from ..sources import step
from . import KERNEL_KEYS, cvss, docker, packages_cut_note  # noqa: F401  KERNEL_KEYS: agent_os reads it here
from .eol import EolDB, level_for

RANK = {"critical": 3, "high": 2, "warning": 1}
SEV = {"CRITICAL": "critical", "HIGH": "high"}
RAILS_GEMS = {"actioncable", "actionmailbox", "actionmailer", "actionpack", "actiontext", "actionview",
              "activejob", "activemodel", "activerecord", "activestorage", "activesupport", "railties", "rails"}
# linux-libc-dev: its CVEs are the kernel's (source linux), the headers it holds are not the running kernel
KERNEL = re.compile(r"^linux-(image|headers|modules|modules-extra|tools|hwe|aws|generic|virtual|libc-dev)")


def _id(*parts) -> str:
    return hashlib.sha1("|".join(map(str, parts)).encode(), usedforsecurity=False).hexdigest()[:12]   # an id, not a secret


def _fixed_for(installed: str, fixed: str) -> str:
    """Trivy gives e.g. "~> 8.0.5, >= 8.0.5.2, >= 8.1.4.1": pick the one on the installed line."""
    cands = [re.sub(r"^[~<>=!\s]+", "", p.strip()) for p in fixed.split(",") if p.strip()]
    cands = [c for c in cands if c]
    if not cands:
        return fixed
    head = ".".join(installed.split(".")[:2])
    same = [c for c in cands if c.startswith(head + ".") or c == head]
    return (same or cands)[-1]


_AT_PLACES = "場所ごとの修正版は「対象」にあります"


def _fix_steps(ptype: str, pkg: str, fixed: str, base: str, target: str) -> list[dict]:
    """The steps that bring an app's package to its fixed version, each as its tool's documents give it. base: the
    app's folder; target: the file the version was read from."""
    q = shlex.quote
    exact, least = q(f"{pkg}@{fixed}"), q(f"{pkg}>={fixed}")
    here = f"cd {q(base)} && "   # one line per app when many apps share the problem

    def up(cmd: str, source: sources.Source | None, when: str = "") -> dict:
        return step(f"開発環境で、{pkg} を {fixed} 以上に上げます{when}。", here + cmd if cmd else "", source,
                    f"開発環境で、{pkg} を修正版に上げます（{_AT_PLACES}）{when}。")

    def indirect(where: str, look: str, cmd: str, source: sources.Source, note: str = "") -> dict:
        when = f"package.json に {pkg} が無いとき、または上げたあとも {look} {pkg} に古い版が残るとき（ほかのパッケージが使っています）は、{where}に"
        return step(f"{when} {pkg} の版 {fixed} を書いて入れ直します{note}。", here + cmd, source,
                    f"{when} {pkg} の修正版を書いて入れ直します（{_AT_PLACES}）{note}。")

    listed = "（package.json に書いてあるとき）"
    if ptype in ("pip", "python-pkg"):
        # pip install alone leaves the file, which the scan reads, as it was; Trivy reads a version from "==" only
        name = target if target.endswith(".txt") else "requirements.txt"
        return [step(f"開発環境で、{name} の {pkg} の行を {pkg}=={fixed} に書き換えて、入れ直します。",
                     f"{here}pip install -r {q(name)}", sources.PIP,
                     f"開発環境で、{name} の {pkg} の行を、{pkg}==修正版 に書き換えて、入れ直します（{_AT_PLACES}）。")]
    if ptype in ("npm", "node-pkg"):
        return [up(f"npm install {exact}", sources.NPM, listed),
                indirect("package.json の overrides ", "npm ls", "npm install", sources.NPM_OVERRIDES,   # a version: EOVERRIDE
                         f'（package.json にも {pkg} があるときは、版の代わりに "${pkg}" と書きます）')]
    if ptype == "pnpm":
        return [up(f"pnpm update {exact}", sources.PNPM, listed),
                indirect("pnpm-workspace.yaml の overrides（pnpm 9 以前は package.json の pnpm.overrides）", "pnpm why", "pnpm install",
                         sources.PNPM_OVERRIDES)]
    if ptype == "yarn":   # Trivy does not tell Yarn 1's lock file from the others', and Yarn 1 has no "up"
        return [up(f"yarn up {exact}", sources.YARN, "（Yarn 2 以降で、package.json に書いてあるとき）"),
                up(f"yarn upgrade {exact}", sources.YARN1, "（Yarn 1 で、package.json に書いてあるとき。yarn --version が 1 で始まります）"),
                indirect("package.json の resolutions ", "yarn why", "yarn install", sources.YARN_RESOLUTIONS)]
    if ptype == "poetry":
        return [up(f"poetry add {least}", sources.POETRY, "（pyproject.toml に書いてあるとき。グループの中なら --group <名前> を足します）"),
                up(f"poetry update {q(pkg)}", sources.POETRY_UPDATE, "（pyproject.toml に無いとき。ほかのパッケージが使っています）")]
    cmd, source = {
        "bundler": (f"bundle update {q(pkg)} --conservative", sources.BUNDLER),
        "pipenv": (f"pipenv upgrade {least}", sources.PIPENV),
        "gomod": (f"go get {q(pkg + '@v' + fixed.lstrip('v'))} && go mod tidy", sources.GO),
        "composer": (f"composer update {q(pkg)}", sources.COMPOSER),
    }.get(ptype, ("", None))
    return [up(cmd, source)]


def _os_steps(ptype: str, pkg: str, fixed: str, os_name: str) -> list[dict]:
    """The steps that update an OS package. os_name: the OS's version as Trivy names it ("2023.12 (Amazon Linux)")."""
    q = shlex.quote
    major = int(m[0]) if (m := re.match(r"[0-9]+", os_name)) else None   # None: not read, and no command is guessed
    old = major in (6, 7)   # of RHEL's family: yum only, as Amazon Linux 2
    restart = "更新したファイルを使っているプロセスを確かめ、そのサービスを再起動します"
    yum = f"sudo yum update {q(pkg)}"
    dnf_tool, yum_tool = (f"sudo {m} install -y {m}-utils && sudo needs-restarting" for m in ("dnf", "yum"))
    if ptype in ("ubuntu", "debian"):
        where, cmd, source = "", f"sudo apt-get update && sudo apt-get install --only-upgrade {q(pkg)}", sources.APT_GET
        after = step("サービスの再起動が要るものは再起動します（needrestart が案内します。無ければ sudo apt-get install needrestart で入れます）。", "sudo needrestart -r l",
                     sources.NEEDRESTART)
    elif ptype == "amazon" and major == 2023:   # it stays on the release it was made from unless told
        where, cmd, source = "Amazon Linux 2023 の台", f"sudo dnf upgrade --releasever=latest {q(pkg)}", sources.AL2023
        after = step(f"{restart}（{where}）。", dnf_tool, sources.DNF_NEEDS_RESTARTING)
    elif ptype == "amazon" and major == 2:
        where, cmd, source = "Amazon Linux 2 の台", yum, sources.YUM_AL2
        after = step(f"{restart}（{where}）。", yum_tool, sources.NEEDS_RESTARTING)
    elif ptype in ("redhat", "centos", "rocky", "alma", "oracle") and major:
        where, cmd, source = (("7 以前の台", yum, sources.KIZ) if old else
                              ("8 以降の台", f"sudo dnf upgrade {q(pkg)}", sources.DNF))
        after = step(f"{restart}（{where}）。", yum_tool if old else dnf_tool,
                     sources.NEEDS_RESTARTING if old else sources.DNF_NEEDS_RESTARTING)
    else:
        where, cmd, source, after = "", "", None, step("更新したファイルを使っているサービスを再起動します。")
    at = f"（{where}）" if where else ""
    if where and pkg.startswith("kernel"):   # a new kernel runs only after a restart of the server
        after = step(f"止めても困らない時間帯に、サーバを再起動します{at}。", "sudo reboot", sources.REBOOT)
    return [step(f"{pkg} を {fixed} 以上に上げます{at}。", cmd, source, f"{pkg} を修正版に上げます{at}（{_AT_PLACES}）。"), after]


def _test_step(ptype: str, base: str) -> dict:
    cmd, source = {"bundler": ("bin/rails test", sources.RAILS_TEST), "npm": ("npm test", sources.NPM_TEST)}.get(ptype, ("", None))
    return step("テストを通してから、いつもの手順でデプロイします。", f"cd {shlex.quote(base)} && {cmd}" if cmd else "", source)


# --------------------------------------------------------------------------- vulnerabilities
def vuln_findings(report: dict, asset: str, group: str, base: str, app: str | None) -> list[dict]:
    out: dict[tuple, dict] = {}
    os_name = str(((report.get("Metadata") or {}).get("OS") or {}).get("Name") or "")
    for res in report.get("Results") or []:
        ptype = res.get("Type", "")
        target = res.get("Target", "")
        source = _sources(res)
        # Ubuntu's: on the kernel's own cards (kernel_findings); elsewhere left to the restart card
        kernel = _kernel_packages(res) if res is ubuntu_os(report) else {}
        for v in res.get("Vulnerabilities") or []:
            if not _named(v):                  # the PC scan's report is not checked as the kiz agent's (agent_os._checked)
                continue
            level = SEV.get(v["Severity"])
            if not level or not v.get("FixedVersion"):
                continue
            pkg, installed = v["PkgName"], v.get("InstalledVersion", "")
            if KERNEL.match(pkg) or pkg in kernel:
                continue
            fixed = _fixed_for(installed, v["FixedVersion"])
            unit = "rails" if ptype == "bundler" and pkg in RAILS_GEMS else pkg
            k = (ptype, unit, target)   # one card per package and lock file, each version there listed on it
            f = out.get(k)
            if f is None:
                where_file = f"{base}/{target}" if app else f"{asset}（OS パッケージ）"
                title_pkg = "Rails" if unit == "rails" else pkg
                f = out[k] = {
                    "kind": "vuln", "level": level, "asset": asset, "assetGroup": group, "app": app, "base": base,
                    # one row per package across apps and servers; the versions are listed per place
                    "key": f"vuln|{ptype}|{unit}", "installed": set(), "pairs": set(), "target": target,
                    "title": f"{title_pkg} に脆弱性",
                    "where": where_file, "pkgs": {}, "ids": [], "fixed": fixed, "ptype": ptype, "vulns": [],
                }
            f["installed"].add(installed)
            f["pairs"].add((pkg, installed))
            if pkg in source:   # an OS package by its source package's name too (libc6: glibc<2.40)
                f["pairs"].add(source[pkg])
            if RANK[level] > RANK[f["level"]]:
                f["level"] = level
            f["vulns"].append(v)
            f["pkgs"].setdefault(pkg, set()).add((v["VulnerabilityID"], v.get("Severity"), str(v.get("Title") or "")[:90],
                                                  cvss.score(v)))
            if _ver_key(fixed) > _ver_key(f["fixed"]):
                f["fixed"] = fixed
    findings = []
    for f in out.values():
        # the highest CVSS first over every package of the card (a Rails card holds several gems): cvss>=9
        # narrows the cards, and the lines say which vulnerability scores that
        every = sorted(((pkg, *x) for pkg, vs in f["pkgs"].items() for x in vs),
                       key=lambda x: (-(x[4] or 0), x[2] != "CRITICAL", x[0], x[1]))
        n = len(every)
        lines = [f"{pkg:<16} {sev:<8} CVSS {score if score is not None else '-':>3} {vid}  {title}"
                 for pkg, vid, sev, title, score in every[:8]]
        if n > len(lines):
            lines.append(f"…ほか {n - len(lines)} 件")
        ptype, unit = f["ptype"], f["key"].split("|")[2]
        versions = sorted(f["installed"], key=_ver_key)
        installed = ", ".join(versions)
        is_app = bool(f["app"])
        if is_app:
            steps = _fix_steps(ptype, unit, f["fixed"], f["base"], f["target"])
            steps.append(_test_step(ptype, f["base"]))
        else:
            steps = _os_steps(ptype, unit, f["fixed"], os_name)
        findings.append({
            **({"app": f["base"]} if is_app else {}),
            "id": _id(f["asset"], f["base"], f["key"], f["target"]) if is_app else _id(f["asset"], f["key"]), "kind": "vuln", "level": f["level"], "asset": f["asset"],
            "assetGroup": f["assetGroup"], "key": f["key"], "title": f["title"],
            "where": f"{f['where']}（{installed} → {f['fixed']}）", "next": f"{unit} を {f['fixed']} に上げる",
            "nextMany": f"{unit} を修正版に上げる",
            "cause": f"{f['where']} で {unit} が {installed} のままです。修正版は {f['fixed']} です。"
                     f"{' Rails の部品はまとめて上がります。' if unit == 'rails' else ''}",
            "causeMany": f"{{n}} か所で {unit} が修正版より古いままです。場所ごとの今の版と修正版は「対象」を見てください。"
                         f"{' Rails の部品はまとめて上がります。' if unit == 'rails' else ''}",
            "evidence": lines, "steps": steps,
            "verify": "次の検査でこの項目が消えれば直っています。",
            # for search (node>=22, rails<8): the packages at this place and the app folder they belong to
            # each package with its own versions; the card's unit (rails) with every one, as it covers them all
            "sw": [list(x) for x in sorted(f["pairs"] | ({(unit, i) for i in versions} if unit not in f["pkgs"] else set()))],
            "scope": f["base"],
            "cvss": cvss.highest(f["vulns"]),   # for search (cvss>=9); the level stays Trivy's
            "cves": _cves(f["vulns"]),
        })
    return findings


def _cves(vulns: list[dict]) -> list[str]:
    """every CVE of a card, not only the evidence's first eight: findings.to_tell compares them"""
    return sorted({str(v["VulnerabilityID"]) for v in vulns})   # a report's id that is no text cannot stop the sort


def _ver_key(v: str) -> tuple:
    return tuple(int(x) if x.isdigit() else 0 for x in re.split(r"[.\-+~]", v)[:6])


# --------------------------------------------------------------------------- EoL
def eol_finding(db: EolDB, product: str, cycle: str, asset: str, group: str, where: str,
                what: str, steps: list[dict], today: dt.date | None = None,
                app: str = "") -> tuple[dict | None, dict | None]:
    """app: the folder of the app the version file belongs to ("" for the OS and AWS)."""
    info = db.lookup(product, cycle)
    if not info:
        return None, None
    level, days = level_for(info["end"], today)
    owner = {"app": app} if app else {}
    inv = {**owner, "product": product, "cycle": cycle, "label": info["label"], "end": info["end"], "days": days,
           "asset": asset, "assetGroup": group, "where": where, "level": level or "ok", "newest": info["newest"],
           # what the card needs, so a kept row (an app or region not scanned again) makes it when it falls due
           "card": {"what": what, "steps": steps, "extended": info.get("extended") or ""}}
    return (eol_card(inv) if level else None), inv


def eol_card(inv: dict) -> dict:
    """The EoL card of an inventory row (eol_finding's), at the row's level and days."""
    product, cycle, end, days, newest, label = (inv["product"], inv["cycle"], inv["end"], inv["days"], inv["newest"],
                                                inv["label"])
    asset, app, card = inv["asset"], inv.get("app") or "", inv.get("card") or {}
    cid = _id(asset, app, product, cycle) if app else _id(asset, product, cycle)
    if "region" in inv:   # a row aws_findings kept: its ids hold the region, as add() makes them
        cid = _id(inv["region"], cid)
    passed = days < 0
    when = f"{-days} 日前に終了" if passed else f"あと {days} 日"
    ext = f" 延長サポート（有償）は {card['extended']} まで。" if card.get("extended") else ""
    return {
        **({"app": app} if app else {}), **({"region": inv["region"]} if "region" in inv else {}),
        "id": cid, "kind": "eol", "level": inv["level"],
        "asset": asset, "assetGroup": inv["assetGroup"],
        "key": f"eol|{product}|{cycle}", "title": f"{label} のサポートが{'終了しています' if passed else ' ' + end + ' に終わります'}",
        "where": inv["where"], "next": f"{newest} へ移行する" if newest and newest != cycle else "移行を計画する",
        "cause": f"{card.get('what', '')}。セキュリティ修正の期限は {end}（{when}）です。{ext}"
                 "1 年前から注意、半年前から High、過ぎたら Critical で知らせます。",
        "causeMany": f"{{n}} か所が {label} を使っています。セキュリティ修正の期限は {end}（{when}）です。{ext}"
                     "1 年前から注意、半年前から High、過ぎたら Critical で知らせます。",
        "evidence": [f"endoflife.date / {product} {cycle}: {end}", f"最新: {newest}"],
        "steps": card.get("steps") or [], "verify": "移行後の検査でこの項目が消えれば完了です。", "end": end, "days": days,
    }


def _days_text(days) -> str:
    if days is None:
        return "期限なし"
    return f"{-days} 日超過" if days < 0 else f"あと {days} 日"


def _os_from_release(text: str) -> tuple[str, str] | None:
    kv = dict(re.findall(r'^(\w+)="?([^"\n]*)"?', text, re.M))
    os_id, ver = kv.get("ID", ""), kv.get("VERSION_ID", "")
    if os_id == "ubuntu":
        return "ubuntu", ver
    if os_id == "debian":
        return "debian", ver.split(".")[0]
    if os_id in ("centos", "rhel", "rocky", "almalinux"):
        return {"rhel": "rhel", "almalinux": "almalinux"}.get(os_id, os_id), ver.split(".")[0]
    if os_id == "amzn":
        return "amazon-linux", ver
    return None


# Frameworks and middleware worth showing per app (package name -> label); versions come from the lock files.
NOTABLE = {
    "bundler": {"rails": "Rails", "sinatra": "Sinatra", "grape": "Grape", "hanami": "Hanami", "puma": "Puma", "unicorn": "Unicorn",
                "passenger": "Passenger", "sidekiq": "Sidekiq", "resque": "Resque", "good_job": "GoodJob", "solid_queue": "Solid Queue",
                "pg": "PostgreSQL (pg)", "mysql2": "MySQL (mysql2)", "trilogy": "MySQL (trilogy)", "sqlite3": "SQLite",
                "redis": "Redis", "mongoid": "MongoDB (mongoid)", "devise": "Devise", "aws-sdk-core": "AWS SDK",
                "twilio-ruby": "Twilio", "slack-ruby-client": "Slack", "selenium-webdriver": "Selenium", "nokogiri": "Nokogiri"},
    "npm": {"express": "Express", "next": "Next.js", "react": "React", "vue": "Vue", "nuxt": "Nuxt", "@nestjs/core": "NestJS",
            "fastify": "Fastify", "koa": "Koa", "hono": "Hono", "typescript": "TypeScript", "vite": "Vite", "webpack": "webpack",
            "pg": "PostgreSQL (pg)", "mysql2": "MySQL (mysql2)", "mysql": "MySQL", "redis": "Redis", "ioredis": "Redis (ioredis)",
            "mongoose": "MongoDB (mongoose)", "prisma": "Prisma", "@prisma/client": "Prisma", "sequelize": "Sequelize",
            "typeorm": "TypeORM", "aws-sdk": "AWS SDK v2", "@aws-sdk/client-s3": "AWS SDK v3", "twilio": "Twilio",
            "@slack/web-api": "Slack", "puppeteer": "Puppeteer", "playwright": "Playwright", "axios": "axios"},
    "pip": {"django": "Django", "flask": "Flask", "fastapi": "FastAPI", "gunicorn": "Gunicorn", "uvicorn": "Uvicorn",
            "celery": "Celery", "sqlalchemy": "SQLAlchemy", "psycopg2": "PostgreSQL (psycopg2)", "psycopg2-binary": "PostgreSQL (psycopg2)",
            "psycopg": "PostgreSQL (psycopg)", "pymysql": "MySQL (PyMySQL)", "redis": "Redis", "boto3": "AWS SDK (boto3)",
            "requests": "requests", "pandas": "pandas", "twilio": "Twilio"},
    "go": {"github.com/gin-gonic/gin": "Gin", "github.com/labstack/echo/v4": "Echo", "gorm.io/gorm": "GORM",
           "github.com/aws/aws-sdk-go-v2": "AWS SDK v2"},
}


def app_profile(adir: Path) -> dict:
    """Languages, frameworks / middleware and lock files of one app, from the collected lock / version files."""
    langs: dict[str, str] = {}
    stack: dict[str, str] = {}
    files = sorted((p for p in adir.rglob("*") if p.is_file() and not p.name.startswith(".kiz-")),
                   key=lambda p: (len(p.relative_to(adir).parts), str(p)))

    def lang(name: str, ver: str) -> None:
        ver = ver.strip().lstrip("v")
        if ver and name not in langs:
            langs[name] = ver

    def pick(kind: str, pkg: str, ver: str) -> None:
        label = NOTABLE[kind].get(pkg.lower())
        if label and label not in stack and ver:
            stack[label] = ver
    for p in files:
        name = p.name
        try:
            text = p.read_text(errors="replace")
        except OSError:
            continue
        if name == ".ruby-version":
            lang("Ruby", text.strip().removeprefix("ruby-"))
        elif name in (".nvmrc", ".node-version"):
            lang("Node.js", text.strip())
        elif name == ".python-version":
            lang("Python", text.strip())
        elif name == ".tool-versions":
            for line in text.splitlines():
                parts = line.split()
                if len(parts) >= 2:
                    lang({"ruby": "Ruby", "nodejs": "Node.js", "python": "Python", "golang": "Go"}.get(parts[0], parts[0]), parts[1])
        elif name == "Gemfile.lock":
            m = re.search(r"^RUBY VERSION\n\s+ruby ([\d.]+)", text, re.M)
            if m:
                lang("Ruby", m[1])
            for gm in re.finditer(r"^    ([A-Za-z0-9_.-]+) \(([\d.]+)[^)]*\)$", text, re.M):
                pick("bundler", gm[1], gm[2])
            m = re.search(r"^BUNDLED WITH\n\s+([\d.]+)", text, re.M)
            if m:
                stack.setdefault("Bundler", m[1])
        elif name == "package-lock.json":
            try:
                pk = json.loads(text).get("packages") or {}
            except ValueError:
                pk = {}
            for key, meta in pk.items():
                if key.startswith("node_modules/") and key.count("node_modules/") == 1:
                    pick("npm", key.removeprefix("node_modules/"), str((meta or {}).get("version") or ""))
            eng = ((pk.get("") or {}).get("engines") or {}).get("node")
            if eng:
                lang("Node.js", str(eng))
        elif name == "yarn.lock":
            for ym in re.finditer(r'^"?(@?[^@\s"]+)@[^\n]*:\n\s+version "?([^"\n]+)"?', text, re.M):
                pick("npm", ym[1], ym[2])
        elif name.startswith("requirements") and name.endswith(".txt"):
            for line in text.splitlines():
                m = re.match(r"^\s*([A-Za-z0-9_.-]+)\s*==\s*([\w.]+)", line)
                if m:
                    pick("pip", m[1], m[2])
        elif name == "go.mod":
            m = re.search(r"^go ([\d.]+)", text, re.M)
            if m:
                lang("Go", m[1])
            for gm in re.finditer(r"^\s*([\w./-]+) v([\w.+-]+)", text, re.M):
                pick("go", gm[1], gm[2])
    branch_file = adir / ".kiz-branch"
    branch = branch_file.read_text().strip() if branch_file.exists() else ""
    return {"langs": [[k, v] for k, v in langs.items()], "stack": [[k, v] for k, v in stack.items()],
            "lockfiles": [str(p.relative_to(adir)) for p in files
                          if not p.name.startswith(".") and not docker.is_docker_file(p.name)][:12],
            "branch": branch if re.fullmatch(r"[A-Za-z0-9._/-]{1,80}", branch) else ""}


# languages / frameworks in the app details -> (endoflife.date product, how to cut the version into its cycle)
EOL_OF = {"Ruby": ("ruby", "minor"), "Node.js": ("nodejs", "major"), "Python": ("python", "minor"), "Go": ("go", "minor"),
          "Rails": ("rails", "minor"), "Django": ("django", "minor"), "React": ("react", "major"), "Vue": ("vue", "major"),
          "Next.js": ("nextjs", "major"), "Nuxt": ("nuxt", "major"), "Express": ("express", "major"),
          "NestJS": ("nestjs", "major"), "Sidekiq": ("sidekiq", "major"), "TypeScript": ("typescript", "minor")}


def with_eol(items: list, db: EolDB, today: dt.date | None = None) -> list:
    """[name, version] -> [name, version, end, days, level]; end / days / level are None when unknown."""
    out = []
    for name, ver in items:
        prod = EOL_OF.get(name)
        nums = re.findall(r"\d+", str(ver))
        info = None
        if prod and nums:
            cycle = nums[0] if prod[1] == "major" or len(nums) < 2 else f"{nums[0]}.{nums[1]}"
            try:
                info = db.lookup(prod[0], cycle)
            except Exception:  # noqa: BLE001  network trouble: show the version without a date
                info = None
        end = info["end"] if info and isinstance(info.get("end"), str) else None
        level, days = level_for(end, today) if end else (None, None)
        out.append([name, ver, end, days, level or ("ok" if end else None)])
    return out


def _app_name(bundle: Path, app: str, base: str) -> str:
    """The name the dashboard shows: a sub-project with its repository in front ("mono/front"), since
    "front" or "web" alone does not say which project it is. scan-host records the repository's folder."""
    def read(name: str) -> str:
        p = bundle / "apps" / app / name
        return p.read_text().strip().rstrip("/") if p.exists() else ""
    repo = read(".kiz-repo")
    if repo and (base == repo or base.startswith(repo + "/")):
        return f"{PurePosixPath(repo).name}/{base[len(repo) + 1:]}" if base != repo else app
    # no repository: the path from the folder that was scanned ("blog/front" under /srv/scripts)
    root = read(".kiz-root")
    if root and base.startswith(root + "/"):
        return base[len(root) + 1:]
    return app


def _remote(bundle: Path, app: str) -> str:
    """The app's git remote as an https link (scan-host already dropped any credentials)."""
    p = bundle / "apps" / app / ".kiz-remote"
    u = p.read_text().strip() if p.exists() else ""
    return u if re.fullmatch(r"https://[A-Za-z0-9.-]+/[A-Za-z0-9._/-]+", u) else ""


# Betterleaks rule -> short name for the title (others: the rule id)
SECRET_NAMES = {"generic-api-key": "API キーらしき値", "private-key": "秘密鍵", "aws-access-token": "AWS のアクセスキー",
                "microsoft-teams-webhook": "Teams の Webhook URL", "slack-webhook-url": "Slack の Webhook URL",
                "teams-workflow-webhook": "Teams の Webhook URL", "sendgrid-api-token": "SendGrid の API キー",
                "twilio-api-key": "Twilio の API キー", "curl-auth-header": "curl の認証ヘッダー", "curl-auth-user": "curl のユーザーとパスワード",
                "github-pat": "GitHub のトークン", "github-fine-grained-pat": "GitHub のトークン", "gcp-api-key": "Google Cloud の API キー",
                "stripe-access-token": "Stripe のキー", "jwt": "JWT", "openai-api-key": "OpenAI の API キー",
                "anthropic-api-key": "Anthropic の API キー", "kiz-env-secret": "パスワードなどの設定値"}


# a target's secret scan has no command to run again yet: ./kiz scan <target> --secrets sends no app files any more
# what kiz before #11 saved on a target's secret card, with no step: cards kept from then get the removal step
NO_RECHECK_BEFORE = "利用者が直しても、kiz は今は確かめ直せません（kiz の開発者が、対象サーバの上で調べる kiz agent を準備しています）。"
# the step that drops a target's secret cards once fixed (also added by the dashboard to cards kept from before)
DROP_AFTER_FIX_STEP = "このフォルダ（中のアプリを含む）の秘密の値をすべて直したら、この結果を消します（PC で、直した台とフォルダの行だけを実行。このフォルダとその下の、直していない秘密の値の結果も消えます）。"
NO_RECHECK_YET = "このフォルダ（中のアプリを含む）の秘密の値をすべて直したら、PC で下のコマンドを実行して、この結果を消します（このフォルダとその下の秘密の値の結果は、直していないものも消えます。脆弱性など、ほかの種類の結果は残ります）。対象サーバの秘密の値は、今は kiz が確かめ直せません。"


# what kiz before this step list said of the git history, unchecked (kiz never reads .git): a saved card's is replaced
HISTORY_SAID_BEFORE = "git の履歴にも残っています。公開しているリポジトリなら、履歴から消すことも検討します。"


# origin's URL as scan-host writes .kiz-remote (https://host/path: an SSH form and a user in the URL dropped, no .git),
# with sed -E as macOS and Linux have it. The first url, the one git fetches from (git config --get gives the last).
# An SSH host alias (gh-alias:acme/a) stays as it is: told, not matched
ORIGIN_URL = ("git config --get-all remote.origin.url | head -n 1 | sed -E "
              "'s#^(ssh://)?git@([^:/]+)[:/]#https://\\2/#; s#^https?://([^@/]+@)?#https://#; s#(\\.git)?/?$##'")
FETCH_ALL = "git fetch --quiet --tags origin '+refs/heads/*:refs/remotes/origin/*'"


def history_check(rel: str, base: str, asset: str, top: str = "", remote: str = "") -> str:
    """The line that looks for the file in the git history, run in the user's clone; it prints nothing when the file
    was never committed. A card for many places has one line each, so the line names its place with ":" (a no-op that
    prints nothing; a "#" comment is an argument in zsh as macOS starts it): the folder, with the space after it that
    the page's search looks for, and the server when no URL tells the repositories apart. With the repository's URL
    (remote) the line runs only in a clone of it, and says so elsewhere: a block of lines pasted at once in one clone
    would look in that one only. top: the file from the repository's top, so the line runs from anywhere in the clone.
    Every branch and tag fetched first, named (a --single-branch clone's own refspec fetches one).
    Literal: a name like ":x.rb" is no pathspec magic."""
    if not (top or rel):
        return ""   # no file name (a card saved without its app folder): the steps stay as many, with no command here
    q = shlex.quote
    name = f": {q(base + ' ')}" + ("" if remote else f" {q(asset)}")
    look = f"{FETCH_ALL} && git --literal-pathspecs log --all --oneline -- {q(top or rel)}"
    if top:   # in a subshell: in a block pasted at once, the next line still runs where it was pasted
        look = f'(cd "$(git rev-parse --show-toplevel)" && {look})'
    if not remote:
        return f"{name} && {look}"
    return (f'{name}; u="$({ORIGIN_URL})"; if [ "$u" = {q(remote)} ]; then {look}; '
            f'else echo {q(remote + " の clone で実行します（ここの origin: ")}"$u"{q("）")}; fi')


def history_steps(rel: str, base: str, asset: str, top: str = "", remote: str = "") -> list[dict]:
    """A secret card's steps for the git history of the app's repository, on the user's clone of it: whether the file
    was ever committed, then git filter-repo's sensitive data removal (2.47 and later) on a fresh clone, as GitHub's
    "Removing sensitive data from a repository" does it. rel: the file, from the app's folder (base, on the server)."""
    return [
        {"text": "開発環境で、このアプリのリポジトリの clone に移り、このファイルを git にコミットしたことがあるか確かめます"
                 "（行は 1 つのリポジトリに 1 行。URL の入った行は、別のリポジトリの clone ではそう出して調べません。"
                 "URL の無い行は、行の頭の : のあとのサーバのフォルダに当たる、clone のフォルダで実行します）。"
                 "「… の clone で実行します」のほかに何も出ず、値をほかの名前のファイルでコミットしたこともなければ、ここで終わりです。",
         "cmd": history_check(rel, base, asset, top, remote)},
        {"text": "出たら、値が git の履歴に残っているかもしれません。同じ開発環境に、履歴を書き換える git filter-repo（2.47 以降。"
                 "Mac では brew install git-filter-repo でも入ります）を入れます。",
         "cmd": "pipx install git-filter-repo", "source": sources.shown(sources.FILTER_REPO)},
        {"text": "コードから値を消した変更をコミットして push し、ほかの人には、終わるまで push を止めてもらいます。自動で push するもの（CI など）も止めます"
                 "（書き換えた履歴を送ると、そのあいだに足されたブランチは消えます）。そのうえで、同じフォルダで、書き換え用にリポジトリを clone し直し、そこに移ります"
                 "（書き換えは、clone したばかりのリポジトリでしかできません。リポジトリが複数なら、リポジトリごとにここからを繰り返します）。",
         # named after the repository: two repositories in one folder (ghq's owner folders) get two clones. From where
         # the fix was pushed: a clone has origin's push URL as its URL, and the rewrite goes back there
         "cmd": 'cd "$(git rev-parse --show-toplevel)" && git clone "$(git remote get-url --push origin)" "../$(basename "$PWD")-history-clean"'
                ' && cd "../$(basename "$PWD")-history-clean"', "source": sources.shown(sources.GITHUB_SECRET)},
        # in the fresh clone's .git, only the user can read it: not a shared path, and the clone's own
        # git filter-repo reads a line's prefix (regex:, glob:) and its last "==>" (what to put instead): both given
        {"text": "消す値を、1 行に 1 つ、literal:値==>***REMOVED*** の形で書いて保存します（頭の literal: と終わりの ==>***REMOVED*** が無いと、"
                 "regex: で始まる値や ==> を含む値は、そのとおりに置き換わりません。複数行の値は 1 行ずつ。ファイルは自分だけが読めるように作ります）。",
         "cmd": '(umask 077 && "${EDITOR:-vi}" .git/kiz-secret-values.txt)', "source": sources.shown(sources.KIZ)},
        {"text": "履歴の中のその値を、ファイルとコミットのメッセージの両方で ***REMOVED*** に置き換えます（元に戻せません）。",
         "cmd": "git filter-repo --sensitive-data-removal --replace-text .git/kiz-secret-values.txt"
                " --replace-message .git/kiz-secret-values.txt", "source": sources.shown(sources.KIZ)},
        {"text": "書き換えた履歴を送ります。GitHub は refs/pull/ を断りますが、断られたのがそれだけなら、そのままで構いません。"
                 "ほかのブランチやタグが断られたら（ブランチの保護など）、保護を一時的に外して、もう一度実行します。",
         "cmd": "git push --force --mirror origin", "source": sources.shown(sources.GITHUB_SECRET)},
        {"text": "送れたら、値を書いたファイルを消します。", "cmd": "rm .git/kiz-secret-values.txt"},
        {"text": "ほかの人には、手元の clone を消して clone し直してもらいます（古い clone から push すると、値が戻ります）。"
                 "fork と GitHub の pull request には値が残るので、要るなら fork の持ち主と GitHub Support に消してもらいます。", "cmd": ""},
    ]


def secret_findings(report: list, asset: str, group: str, base: str, app: str, rescan: str = "",
                    repo: str = "", remote: str = "") -> list[dict]:
    """Betterleaks (dir mode, --redact) results -> one finding per place. The secret itself is never kept.
    rescan: the command that looks again (./kiz scan kiz-server <folder>); a target has none yet.
    repo, remote: the repository folder the app sits in on the server and its https URL, as scan-host found them."""
    # the app's folder from the repository's top; a folder that is not above the app (sent by the server) is not used
    sub = "" if base == repo else base[len(repo) + 1:] if repo and base.startswith(repo + "/") else None
    verify = f"次の {rescan} でこの項目が消えれば完了です。" if rescan else NO_RECHECK_YET
    out = []
    for r in report or []:
        rule = str(r.get("RuleID") or "secret")
        desc = SECRET_NAMES.get(rule, rule)
        rel = re.sub(r"^/scan/src/[^/]+/", "", str(r.get("File") or ""))
        line = r.get("StartLine") or 0
        where = f"{base}/{rel}:{line}"
        out.append({
            "id": _id(asset, "secret", where), "kind": "secret", "level": "high", "asset": asset, "assetGroup": group,
            "key": f"secret|{rule}", "title": f"コードに秘密の値（{desc}）", "where": where,
            "next": "値を無効にして作り直し、コードから消す", "nextMany": "値を無効にして作り直し、コードから消す",
            "cause": f"{app} の {rel} の {line} 行目に、{desc} とみられる値が書かれています（検出の規則: {rule}）。",
            "causeMany": f"{{n}} か所のコードに、{desc} とみられる値が書かれています（検出の規則: {rule}）。",
            "evidence": [f"{where}  {rule}"],
            "steps": [{"text": "サーバでその行を見て、本物の値か確かめます（画面には値を出していません）。",
                       "cmd": f"sed -n '{int(line)}p' {shlex.quote(base + '/' + rel)}"},
                      {"text": "本物なら漏れたものとして、発行元でその値を無効にし、新しい値を作ります。", "cmd": ""},
                      {"text": "コードから消し、環境変数や秘密の管理（.env、AWS Secrets Manager など）から読むようにします。", "cmd": ""}]
                     + history_steps(rel, base, asset, *((f"{sub}/{rel}" if sub else rel, remote) if sub is not None else ()))
                     + ([] if rescan else [
                      # a target's secret values cannot be checked again yet: the user drops them once fixed
                      {"text": DROP_AFTER_FIX_STEP,
                       # stored as "kiz server"; the command takes kiz-server
                       "cmd": f"./kiz remove {shlex.quote('kiz-server' if asset == 'kiz server' else asset)} "
                              f"{shlex.quote(base)} --secrets"}]),
            "verify": verify,
            "scope": base, "sw": [], "app": base,
        })
    return out


def _minor(v: str) -> str:
    parts = re.findall(r"\d+", v)
    return ".".join(parts[:2]) if len(parts) >= 2 else (parts[0] if parts else "")


def _profile_with_eol(adir: Path, db: EolDB, today: dt.date | None) -> dict:
    prof = app_profile(adir)
    return {**prof, "langs": with_eol(prof["langs"], db, today), "stack": with_eol(prof["stack"], db, today)}


# What kiz server receives from a server, as ./kiz scan saw it (scan-host.sh writes monitoring.json): the Wazuh
# agent (intrusion detection, OS configuration checks) and the Zabbix agent (up/down, load). The dashboard shows a
# missing one with the command that adds it; it replaces Zabbix's with what Zabbix says now.
MONITOR_STATES = {"active", "available", "pending", "stopped", "none", "unknown"}


def _monitoring(bundle: Path) -> dict | None:
    try:
        raw = json.loads((bundle / "monitoring.json").read_text())
    except (OSError, ValueError):
        return None   # an older scan: not known
    if not isinstance(raw, dict):
        return None
    # sent by the target: anything, a list too (unhashable: "in" a set would raise)
    out = {k: v if isinstance(v := raw.get(k), str) and v in MONITOR_STATES else "unknown" for k in ("wazuh", "zabbix")}
    # the agent's id on kiz server's Wazuh: it goes into a link on the dashboard, so digits only
    if isinstance(wid := raw.get("wazuhId"), str) and re.fullmatch(r"[0-9]{1,8}", wid):
        out["wazuhId"] = wid
    return out


# The OS packages, for search ("which servers have nginx?"), with or without a vulnerability: Trivy lists them
# (--list-all-pkgs) from the package database the target sent. The target may be taken over, so only names and
# versions of a package's shape are kept, at most PACKAGES_MAX (a real server has a few thousand).
PACKAGES_MAX = 20000
_PKG_NAME = re.compile(r"[a-z0-9][a-z0-9.+_~-]{0,127}")
_PKG_VER = re.compile(r"[A-Za-z0-9.+~_-]{0,64}")


def _pkg(name, ver) -> tuple[str, str] | None:
    """(name, version) when both have a package's shape; the name lowercased."""
    if not isinstance(name, str) or not isinstance(ver, str):
        return None
    name = name.lower()
    return (name, ver) if _PKG_NAME.fullmatch(name) and _PKG_VER.fullmatch(ver) else None


def _sources(res) -> dict[str, tuple[str, str]]:
    """{package name: (its source package's name, version)} of a Trivy result listing the OS packages."""
    out = {}
    if isinstance(res, dict) and res.get("Class") == "os-pkgs":
        for p in res.get("Packages") or []:
            if isinstance(p, dict) and p.get("SrcName") and p.get("SrcName") != p.get("Name"):
                src = _pkg(p.get("SrcName"), p.get("SrcVersion") or p.get("Version"))
                if src and isinstance(p.get("Name"), str):
                    out[p["Name"]] = src
    return out


def os_packages(report: dict) -> tuple[list[list[str]], str] | None:
    """([name, upstream version] ..., the last name kept when there were too many, else "") from Trivy's report
    of the OS packages; None when none was read (no package database: not known, which is not "none").
    Each package by its own name and by its source package's (openssh-server and openssh, libc6 and glibc)."""
    found: set[tuple[str, str]] = set()
    for res in report.get("Results") or [] if isinstance(report, dict) else []:
        if not isinstance(res, dict) or res.get("Class") != "os-pkgs":
            continue
        for p in res.get("Packages") or []:
            if isinstance(p, dict):
                found |= {x for x in (_pkg(p.get("Name"), p.get("Version")),
                                      _pkg(p.get("SrcName"), p.get("SrcVersion") or p.get("Version"))) if x}
    if not found:
        return None
    kept = sorted(found)[:PACKAGES_MAX]
    return [list(x) for x in kept], kept[-1][0] if len(found) > len(kept) else ""


def app_eol(adir: Path, app: str, base: str, asset: str, group: str, db: EolDB,
            today: dt.date | None = None) -> list[tuple]:
    """eol_finding pairs of one app's folder of lock and version files (base: the app's folder on the server): its
    Ruby (.ruby-version), Rails (Gemfile.lock) and Node.js (.node-version, .nvmrc)."""
    pairs = []
    rv = adir / ".ruby-version"
    if rv.is_file() and _minor(rv.read_text()):
        pairs.append(eol_finding(db, "ruby", _minor(rv.read_text()), asset, group, f"{base}/.ruby-version",
                                 f"{app} は Ruby {_minor(rv.read_text())} です",
                                 [{"text": ".ruby-version と Dockerfile の Ruby を新しい版に上げ、テストを通します。", "cmd": ""}], today, base))
    lock = adir / "Gemfile.lock"
    if lock.is_file():
        m = re.search(r"^    rails \(([\d.]+)\)", lock.read_text(), re.M)
        if m:
            pairs.append(eol_finding(db, "rails", _minor(m.group(1)), asset, group, f"{base}/Gemfile.lock",
                                     f"{app} は Rails {m.group(1)} です",
                                     [step("テストを揃え、マイナーバージョンを 1 つずつ上げます。Gemfile の Rails の版を上げてから、設定を更新します。",
                                           "bundle update rails && bin/rails app:update", sources.RAILS)], today, base))
    for vf in (".node-version", ".nvmrc"):
        p = adir / vf
        if p.is_file() and re.search(r"\d+", p.read_text()):
            major = re.search(r"\d+", p.read_text()).group(0)
            pairs.append(eol_finding(db, "nodejs", major, asset, group, f"{base}/{vf}", f"{app} は Node.js {major} です",
                                     [step("Node.js を新しい LTS に上げ、テストを通します。", "", sources.NODE)], today, base))
            break
    return pairs


def os_eol(db: EolDB, release: str, asset: str, group: str, today: dt.date | None = None) -> tuple | None:
    """The eol_finding pair of the OS an os-release names; None when it names none kiz judges."""
    os_info = _os_from_release(release) if release else None
    if not os_info:
        return None
    prod, cycle = os_info
    nxt = {"ubuntu": [
        step("データのバックアップを取り、今の版のパッケージをすべて最新にします（/run/reboot-required ができたら、再起動してから次へ進みます）。",
             "sudo apt update && sudo apt dist-upgrade -o APT::Get::Always-Include-Phased-Updates=true",
             sources.UBUNTU_RELEASE),
        step("検証環境で新しい LTS に上げて、アプリが動くか試します。", "sudo do-release-upgrade", sources.UBUNTU_RELEASE)]}.get(prod, [])
    return eol_finding(db, prod, cycle, asset, group, f"{asset}（OS）", f"{asset} は {prod} {cycle} です",
                       [{"text": "移行する時期と順番を決めます（検証環境から）。", "cmd": ""}] + nxt +
                       [{"text": "すぐ移れない場合は、延長サポート（有償）の利用を検討します。", "cmd": ""}], today)


def host_findings(bundle: Path, db: EolDB, today: dt.date | None = None) -> dict:
    meta = json.loads((bundle / "meta.json").read_text())
    asset, group = meta["source"], meta.get("group") or meta["source"]
    findings, inventory = [], []

    def add(pair):
        f, inv = pair
        if f:
            findings.append(f)
        if inv:
            inventory.append(inv)

    # OS packages
    packages, kernel_known, kernel_said, kernel_judged = None, True, "", False
    if (bundle / "trivy/os.json").exists():
        report = json.loads((bundle / "trivy/os.json").read_text())
        findings += vuln_findings(report, asset, group, "", None)
        kernel, kernel_known, kernel_said = kernel_findings(report, str(meta.get("kernel") or ""), asset, group)
        kernel_judged = kernel_known and ubuntu_os(report) is not None
        findings += kernel
        packages = os_packages(report)
    # OS EoL
    rel = bundle / "os-release"
    release = rel.read_text() if rel.exists() else ""
    os_info = _os_from_release(release) if release else None
    pair = os_eol(db, release, asset, group, today)
    if pair:
        add(pair)
    # kernel: newer installed than running -> reboot
    running, newest = meta.get("kernel", ""), _newer_kernel(meta)
    if newest:
        findings.append({
            "id": _id(asset, "reboot"), "kind": "reboot", "level": "high", "asset": asset, "assetGroup": group,
            "key": "reboot|kernel", "title": "再起動待ち（古いカーネルで動作中）", "where": f"{asset}（OS）",
            "next": "メンテナンス時間に再起動", "causeMany": "{n} 台で、より新しいカーネルが入っていますが、再起動していないため古いカーネルで動いています。", "cause": f"より新しいカーネル {newest} が入っていますが、再起動していないため {running} で動いています。"
                                                     f"{'稼働 ' + str(meta.get('uptime_days')) + ' 日。' if meta.get('uptime_days') else ''}",
            "evidence": [f"uname -r: {running}", f"入っている最新: {newest}",
                         f"/var/run/reboot-required: {'あり' if meta.get('reboot_required') else 'なし'}"],
            "steps": sources.REBOOT_STEPS,
            "verify": "再起動後の検査でこの項目が消えれば完了です。",
        })
    # apps
    for app, base in (meta.get("apps") or {}).items():
        rep = bundle / f"trivy/app-{app}.json"
        if rep.exists():
            findings += vuln_findings(json.loads(rep.read_text()), asset, group, base, app)
        for pair in app_eol(bundle / "apps" / app, app, base, asset, group, db, today):
            add(pair)
    # Docker: Dockerfile / compose misconfigurations, vulnerable base and running images
    findings += docker.bundle_findings(bundle, meta, asset, group)
    # secrets in the apps' code (./kiz scan kiz-server; the reports are redacted)
    secrets_by_app: dict[str, int] = {}
    looked = meta.get("secrets") or {}   # the command that looks again (kiz server: ./kiz scan kiz-server)
    here = looked.get("rescan") == "./kiz scan kiz-server"
    for app, base in (meta.get("apps") or {}).items():
        rep = bundle / f"secrets/app-{app}.json"
        if rep.exists():
            # the app's folder too: ./kiz scan reads only the folders it is given
            rescan = f"./kiz scan kiz-server {shlex.quote(base)}" if here else ""
            repo_file = bundle / "apps" / app / ".kiz-repo"
            # as scan-host wrote it (no newline): a name may end in a space
            repo = repo_file.read_text().rstrip("/") if repo_file.exists() else ""
            found = secret_findings(json.loads(rep.read_text() or "[]"), asset, group, base, app, rescan,
                                    repo=repo, remote=_remote(bundle, app))
            secrets_by_app[app] = len(found)
            findings += found
    usage = meta.get("usage") if (meta.get("usage") or {}).get("values") else None
    facts = dict(meta.get("info") or {})
    os_inv = next((i for i in inventory if i["where"].endswith("（OS）")), None)
    info = {"種類": "サーバ", "OS": facts.get("os") or (f"{os_info[0]} {os_info[1]}" if os_info else ""),
            "OS の期限": f'{os_inv["end"]}（{_days_text(os_inv["days"])}）' if os_inv and os_inv.get("end") else "",
            "ホスト名": facts.get("hostname", ""), "IP": facts.get("ips", []), "CPU": facts.get("cpus", ""),
            "メモリ": f'{int(facts["mem_mb"]) / 1024:.1f} GB' if str(facts.get("mem_mb", "")).isdigit() else "",
            "カーネル": f'{running}{"（再起動待ち: " + newest + "）" if newest else ""}'
                        f'{"。" + kernel_said if kernel_said else ""}',
            "稼働": f'{meta["uptime_days"]} 日' if meta.get("uptime_days") is not None else "",
            "待ち受けポート": [f'{p["addr"]}{" " + p["proc"] if p.get("proc") else ""}' for p in facts.get("ports", [])],
            "コンテナ": [f'{c.get("name")}（{c.get("image")}）' for c in facts.get("containers") or []],
            # each an image, where it is used and why: not checked is not "no problem" (the last result is kept)
            "検査していないイメージ": docker.unchecked_lines(docker.unchecked_images(bundle)),
            "アプリ": [{"name": _app_name(bundle, a, b), "dir": b, "url": _remote(bundle, a), "docker": docker.app_docker(bundle / "apps" / a),
                        "secrets": secrets_by_app.get(a) if (bundle / f"secrets/app-{a}.json").exists() else None,
                        **_profile_with_eol(bundle / "apps" / a, db, today)}
                       for a, b in (meta.get("apps") or {}).items()],
            "検査": meta.get("collected", "")}
    monitoring = _monitoring(bundle)
    if monitoring:
        info["監視"] = monitoring
    one = {"name": asset, "group": group, "info": info}
    if kernel_judged and meta.get("collected"):
        one["kernelAt"] = meta["collected"]          # findings.newest_os: the newer judgement's kernel cards are shown
    if packages is not None:
        one["packages"], last = packages
        if last:   # never silently: the search would say "not installed" for the rest
            one["packagesCut"] = last   # said again while a later scan that reads none keeps this list
            info["パッケージ"] = packages_cut_note(last)
    return {"source": asset, "group": group, "collected": meta.get("collected"), "findings": findings,
            "inventory": inventory, "assets": [one],
            "history": [usage] if usage else [], "scan": {**_looked_at(bundle, meta), **({} if kernel_known else {"kernel_unknown": True})}}


def _newer_kernel(meta: dict) -> str:
    """the newest kernel installed (scan-host.sh's list, flavour cut) when newer than the running one, else ''"""
    running, installed = meta.get("kernel", ""), meta.get("kernels_installed", [])
    newest = max(installed, key=_ver_key) if installed else ""
    return newest if running and newest and _ver_key(newest) > _ver_key(running.replace("-generic", "")) else ""


def _looked_at(bundle: Path, meta: dict) -> dict:
    """What this scan read, for findings.merge_host: the target sends meta.json, so only absolute paths count."""
    def folders(key):
        return [p for p in meta.get(key) or [] if isinstance(p, str) and p.startswith("/")]
    return {"roots": folders("roots"), "unread": folders("unread"),
            "unread_secrets": folders("unread_secrets"),   # read for all but secret values (Betterleaks skips them)
            "secrets": (bundle / "secrets").is_dir(),        # scan-ingest stops when the secret scan fails
            # Trivy could not pull them, or kiz server did not let it (their registry, their form)
            "unscanned_images": sorted(docker.unchecked_images(bundle)),
            # scan-ingest checks the Docker files of each app that has them; no report: the check did not finish
            "unscanned_config": [base for app, base in (meta.get("apps") or {}).items()
                                 if (docker.app_docker(bundle / "apps" / app) or {}).get("files")
                                 and not (bundle / f"trivy/config-{app}.json").exists()]}


def with_history(result: dict, previous: dict | None) -> dict:
    """Append this scan's usage snapshot to the stored history and rebuild the usage trends."""
    hist = ((previous or {}).get("history") or []) + result.get("history", [])
    hist = sorted({h["at"]: h for h in hist}.values(), key=lambda h: h["at"])[-HISTORY_MAX:]
    result["history"] = hist
    result["trends"] = usage_trends(hist, result["source"]) if hist else []
    return result


# --------------------------------------------------------------------------- cost trends
RISE_RATIO, RISE_MIN_USD = 1.15, 1.0   # last 7 days vs the 28 days before: +15% and +1 USD/day


def _epoch(day: str) -> int:
    return int(dt.datetime.fromisoformat(day).replace(tzinfo=dt.timezone.utc).timestamp())


def cost_series(points: list[list], host: str, metric: str, unit: str = "USD") -> dict | None:
    """points: [["YYYY-MM-DD", amount], ...] (daily). The newest day is dropped: Cost Explorer is ~1 day late."""
    pts = [(d, float(v)) for d, v in points][:-1]
    if len(pts) < 14:
        return None
    last7 = [v for _, v in pts[-7:]]
    prev = [v for _, v in pts[-35:-7]] or last7
    a7, ap = sum(last7) / len(last7), sum(prev) / len(prev)
    rising = a7 >= ap * RISE_RATIO and a7 - ap >= RISE_MIN_USD
    last_day = dt.date.fromisoformat(pts[-1][0])
    month = last_day.replace(day=1)
    mtd = sum(v for d, v in pts if dt.date.fromisoformat(d) >= month)
    days_in_month = ((month.replace(day=28) + dt.timedelta(days=4)).replace(day=1) - month).days
    projected = mtd + a7 * (days_in_month - last_day.day)
    prev_month_start = (month - dt.timedelta(days=1)).replace(day=1)
    prev_month = sum(v for d, v in pts if prev_month_start <= dt.date.fromisoformat(d) < month)
    change = f"{(a7 / ap - 1) * 100:+.0f}%" if ap else "—"
    note = (f"直近 7 日は 1 日あたり {a7:.2f} {unit}（その前の 4 週は {ap:.2f}、{change}）。"
            f"今月の見込みは {projected:.0f} {unit}" + (f"（先月 {prev_month:.0f}）。" if prev_month else "。"))
    if rising:
        note += " 増えている原因は、Cost Explorer でサービスごとの内訳を確かめてください。"
    return {"host": host, "metric": metric, "unit": unit, "now": round(a7, 2), "rising": rising,
            "change": change, "note": note, "points": [[_epoch(d), round(v, 4)] for d, v in pts]}


USAGE_LIMIT, HISTORY_MAX = 90.0, 400


def usage_trends(history: list[dict], host: str) -> list[dict]:
    """Agentless usage history (one snapshot per scan) -> charts with a linear forecast to 90%."""
    series: dict[str, list] = {}
    for snap in history:
        for metric, value in (snap.get("values") or {}).items():
            series.setdefault(metric, []).append([int(snap["at"]), float(value)])
    out = []
    for metric, pts in sorted(series.items()):
        pts.sort()
        now_v = pts[-1][1]
        span = (pts[-1][0] - pts[0][0]) / 86400
        enough = len(pts) >= 3 and span >= 1
        slope = 0.0
        if enough:
            xs, ys = [p[0] / 86400 for p in pts], [p[1] for p in pts]
            mx, my = sum(xs) / len(xs), sum(ys) / len(ys)
            slope = sum((x - mx) * (y - my) for x, y in zip(xs, ys)) / (sum((x - mx) ** 2 for x in xs) or 1)
        delta = slope * span
        rising = enough and slope > 0 and delta >= 3
        days_left = round((USAGE_LIMIT - now_v) / slope) if rising and now_v < USAGE_LIMIT else None
        note = None if enough else f"検査のたびに 1 点ずつ記録します（今 {len(pts)} 点）。1 日以上たまると増え方と予測を出します。"
        out.append({"host": host, "metric": metric + ("（検査時点）" if metric == "CPU" else ""), "unit": "%",
                    "now": round(now_v, 1), "delta": round(delta, 1) if enough else 0.0, "rising": rising,
                    "limit": USAGE_LIMIT, "daysToLimit": days_left if days_left is not None and days_left < 3650 else None,
                    "learning": not enough, "note": note, "points": pts})
    return out


def cost_trends(cost: dict, source: str) -> list[dict]:
    host = f"AWS {source}"
    out = []
    total = cost_series(cost.get("daily", []), host, "料金（1 日あたり・合計）", cost.get("unit", "USD"))
    if total:
        out.append(total)
    services = cost.get("services", {})
    top = sorted(services, key=lambda k: -sum(v for _, v in services[k][-30:]))[:3]
    for name in top:
        sr = cost_series(services[name], host, f"料金：{name}", cost.get("unit", "USD"))
        if sr:
            out.append(sr)
    return out


def _launched(value, tz: dt.tzinfo | None) -> str:
    """EC2 LaunchTime (the last start: a stop and start moves it) as "YYYY-MM-DD HH:MM" in the configured time zone."""
    if not isinstance(value, str) or not value:
        return ""
    try:
        at = dt.datetime.fromisoformat(value)
    except ValueError:
        return value[:16]
    if at.tzinfo is None:
        at = at.replace(tzinfo=dt.timezone.utc)
    return at.astimezone(tz).strftime("%Y-%m-%d %H:%M")


def _rds_steps(engine: str, profile: str, region: str, name: str) -> list[dict]:
    q = shlex.quote
    aurora = {"aurora-mysql": sources.AURORA_MYSQL, "aurora-postgresql": sources.AURORA_POSTGRES}.get(engine)
    page = aurora or sources.RDS
    test = step("スナップショットを取り、検証用に復元して新しい版で試します。", "", page)
    if aurora:   # the version is the cluster's, whose name kiz does not read
        return [test, step(f"{name} の入っている Aurora のクラスターのエンジンを、次のメンテナンスの時間に上げます"
                           "（インスタンスではなくクラスターを変えます。aws rds modify-db-cluster）。", "", page)]
    return [test, step("次のメンテナンスの時間にエンジンを上げます（NEW_VERSION を、上げる版に書き換えます）。",
                       f"aws rds modify-db-instance --profile {q(profile)} --region {q(region)} --db-instance-identifier {q(name)} "
                       "--engine-version NEW_VERSION --allow-major-version-upgrade --no-apply-immediately", page)]


def aws_findings(inv: dict, source: str, group: str, db: EolDB, today: dt.date | None = None,
                 tz: dt.tzinfo | None = None) -> dict:
    findings, inventory, assets = [], [], []
    account = str(inv.get("account") or "")

    # every item names its region: a scan replaces only the regions it read (findings.merge_aws), and a name
    # is unique only within a region, so the region is part of each id too
    def add(pair, region):
        f, i = pair
        if f:
            findings.append({**f, "id": _id(region, f["id"]), "region": region})
        if i:
            inventory.append({**i, "region": region})

    for fn in inv.get("lambda", []):
        name, rt, region = fn["name"], fn.get("runtime") or "", fn.get("region", "")
        g = f"{group}: Lambda"
        eol = db.lookup("aws-lambda", rt) if rt else None
        assets.append({"name": name, "group": g, "region": region, "info": {
            "種類": "Lambda", "アカウント": source, "アカウント ID": account, "リージョン": region, "ランタイム": rt or f'コンテナイメージ（{fn.get("package") or "Image"}）',
            "ランタイムの期限": f'{eol["end"]}（{_days_text(level_for(eol["end"], today)[1])}）' if eol and eol.get("end") else "",
            "メモリ": f'{fn["memory"]} MB' if fn.get("memory") else "", "アーキテクチャ": fn.get("arch") or "",
            "最終更新": (fn.get("modified") or "")[:10]}})
        if not rt:
            continue  # container images have no managed runtime
        info = db.lookup("aws-lambda", rt)
        newest = info["newest"] if info else None
        steps = [{"text": f"コードを {newest or '新しいランタイム'} で動くように直し、テストします。", "cmd": ""},
                 step("ランタイムを切り替えます（SAM / Terraform 管理ならそちらを直します）。"
                      + ("" if newest else "NEW_RUNTIME を、新しいランタイムの名前に書き換えます。"),
                      f"aws lambda update-function-configuration --profile {shlex.quote(source)} --region {shlex.quote(region)} "
                      f"--function-name {shlex.quote(name)} --runtime {shlex.quote(newest or 'NEW_RUNTIME')}", sources.LAMBDA)]
        if info:
            add(eol_finding(db, "aws-lambda", rt, name, g, f"Lambda {name}（{region}）", f"{name} は {rt} で動いています", steps, today), region)
        elif re.match(r"(python3\.[0-7]|python2|nodejs([0-9]|1[0-4])(\.|$)|ruby2|go1\.x|dotnetcore|java8$)", rt):
            findings.append({
                "region": region, "id": _id(region, name, "aws-lambda", rt), "kind": "eol", "level": "critical", "asset": name, "assetGroup": g,
                "key": f"eol|aws-lambda|{rt}", "title": f"Lambda {rt} はサポートが終了しています",
                "where": f"Lambda {name}（{region}）", "next": "新しいランタイムへ移行する",
                "cause": f"{rt} は AWS のサポートがすでに終わり、セキュリティ修正が届きません。",
                "causeMany": f"{{n}} か所が {rt} を使っています。AWS のサポートはすでに終わり、セキュリティ修正が届きません。",
                "evidence": [f"runtime: {rt}"], "steps": steps, "verify": "移行後の検査でこの項目が消えれば完了です。",
                "end": None, "days": None,
            })
    for db_ in inv.get("rds", []):
        name, engine, ver, region = db_["name"], db_["engine"], db_["version"], db_.get("region", "")
        g = f"{group}: RDS"
        assets.append({"name": name, "group": g, "region": region, "info": {
            "種類": "RDS", "アカウント": source, "アカウント ID": account, "リージョン": region, "エンジン": f"{engine} {ver}",
            "クラス": db_.get("class") or "", "エンドポイント": f'{db_.get("host") or ""}:{db_.get("port") or ""}'.strip(":"),
            "マルチ AZ": "はい" if db_.get("multi_az") else "いいえ",
            "外部公開": "はい（要確認）" if db_.get("public") else "いいえ",
            "暗号化": "はい" if db_.get("encrypted") else "いいえ（要確認）"}})
        prod = {"mysql": "amazon-rds-mysql", "postgres": "amazon-rds-postgresql", "mariadb": "amazon-rds-mariadb",
                "aurora-mysql": "amazon-aurora-mysql", "aurora-postgresql": "amazon-aurora-postgresql"}.get(engine)
        if prod:
            cycle = _minor(ver) if engine in ("mysql", "mariadb") else ver.split(".")[0]
            add(eol_finding(db, prod, cycle, name, g, f"RDS {name}（{region}）", f"{name} は {engine} {ver} です",
                            _rds_steps(engine, source, region, name), today), region)
    for ec2 in inv.get("ec2", []):
        name, ami, region = ec2.get("name") or ec2["id"], ec2.get("ami_name") or "", ec2.get("region", "")
        g = f"{group}: EC2"
        assets.append({"name": name, "group": g, "region": region, "info": {
            "種類": "EC2", "アカウント": source, "アカウント ID": account, "リージョン": region, "インスタンス": f'{ec2["id"]}（{ec2.get("type") or ""}）',
            "状態": ec2.get("state") or "", "OS・AMI": ami or ec2.get("platform") or "",
            "IP": [x for x in (ec2.get("private_ip"), ec2.get("public_ip")) if x],
            "セキュリティグループ": ec2.get("sg") or [], "最終起動": _launched(ec2.get("launched"), tz)}})
        osp = None
        if re.search(r"amzn-?2023|al2023|amazon_linux_2023", ami):
            osp = ("amazon-linux", "2023")
        elif re.search(r"amzn2-|amazon_linux_2[^0]|amzn2", ami):
            osp = ("amazon-linux", "2")
        m = re.search(r"ubuntu-\w+-(\d\d\.\d\d)", ami)
        if m:
            osp = ("ubuntu", m.group(1))
        if osp:
            add(eol_finding(db, osp[0], osp[1], name, g, f"EC2 {name}（{region}）", f"{name} の OS は {osp[0]} {osp[1]} です",
                            [{"text": "新しい AMI で作り直す計画を立てます。", "cmd": ""}], today), region)
        m = re.search(r"eb_(ruby|python|node(?:js)?|php)(\d)(\d+)", ami)
        if m:
            lang = {"node": "nodejs", "nodejs": "nodejs"}.get(m.group(1), m.group(1))
            cyc = f"{m.group(2)}.{m.group(3)}" if lang != "nodejs" else m.group(2) + m.group(3)
            add(eol_finding(db, lang, cyc, name, g, f"Elastic Beanstalk {name}（{region}）", f"{name} は {lang} {cyc} のプラットフォームです",
                            [step("新しいプラットフォームのバージョンに切り替えます（Beanstalk のマネージド更新でも可）。", "", sources.BEANSTALK)], today), region)
    return {"source": source, "group": group, "collected": inv.get("collected"), "findings": findings,
            "inventory": inventory, "assets": assets,
            "trends": cost_trends(inv["cost"], source) if inv.get("cost") else [],
            # what was read, for findings.merge_aws: the regions scanned, and whether Cost Explorer answered
            "scan": {"regions": [r for r in inv.get("regions") or [] if isinstance(r, str) and re.fullmatch(r"[a-z0-9-]+", r)],
                     "cost": isinstance(inv.get("cost"), dict)}}


def _deb_order(c: str) -> int:
    """a character's weight in dpkg's comparison of the non-digit parts: ~ before the end, letters before the rest"""
    if c == "~":
        return -1
    return ord(c) if c.isalpha() else ord(c) + 256


def _deb_part(a: str, b: str) -> int:
    """dpkg's verrevcmp on an upstream version or a revision: non-digits by _deb_order, then digits as numbers"""
    i = j = 0
    while i < len(a) or j < len(b):
        while (i < len(a) and not a[i].isdigit()) or (j < len(b) and not b[j].isdigit()):
            x = _deb_order(a[i]) if i < len(a) and not a[i].isdigit() else 0
            y = _deb_order(b[j]) if j < len(b) and not b[j].isdigit() else 0
            if x != y:
                return -1 if x < y else 1
            i, j = i + 1, j + 1
        m = re.match(r"[0-9]*", a[i:]).group(0)
        n = re.match(r"[0-9]*", b[j:]).group(0)
        if int(m or 0) != int(n or 0):
            return -1 if int(m or 0) < int(n or 0) else 1
        i, j = i + len(m), j + len(n)
    return 0


def _deb_split(v: str) -> tuple[int, str, str]:
    epoch, _, rest = v.partition(":") if ":" in v else ("0", "", v)
    upstream, _, revision = rest.rpartition("-") if "-" in rest else (rest, "", "")
    return int(epoch) if epoch.isdigit() else 0, upstream, revision


def deb_cmp(a: str, b: str) -> int:
    """<0, 0 or >0 as Debian version a is older than, the same as or newer than b (Debian Policy 5.6.12)"""
    (ea, ua, ra), (eb, ub, rb) = _deb_split(a), _deb_split(b)
    if ea != eb:
        return -1 if ea < eb else 1
    return _deb_part(ua, ub) or _deb_part(ra, rb)


# --------------------------------------------------------------------------- the kernel (docs/decisions.md 78.)
# Ubuntu ships a kernel as packages named after its ABI (linux-modules-6.8.0-1008-aws), built from one source package
# (linux-aws) but signed apart (linux-signed-aws, which no advisory names). The meta packages (linux-aws, source
# linux-meta-aws) pull the newest ABI in: a fix comes as a new ABI, never as a newer version of the running one.
_NOT_KERNEL_SOURCE = re.compile(r"linux-(signed|meta|restricted-modules|firmware)")
_ABI = re.compile(r"\d+\.\d+\.\d+-\d+-(.+)")              # 6.8.0-1008-aws: its flavour is aws
_MODULES = "linux-modules-"
# a Debian package name (lower case letters, digits, + - ., two characters at least, alphanumeric first): it cannot
# read as an option or a second command where an operator pastes it
DEB_NAME = re.compile(r"[a-z0-9][a-z0-9+.-]{1,99}")
KERNEL_UNKNOWN = "動いているカーネルのパッケージが一覧に無いため、カーネルの脆弱性を判定していません（前の結果を出しています）"
KERNEL_NOT_SENT = "動いているカーネルが報告に無いため、カーネルの脆弱性を判定していません（前の結果を出しています）"
KERNEL_NOT_UBUNTU = "カーネルの脆弱性は、Ubuntu のほかはまだ判定していません"
_by_version = functools.cmp_to_key(lambda a, b: deb_cmp(a, b))


def _src_version(p: dict) -> str:
    """a package's source version as dpkg writes it ([epoch:]upstream[-revision]) from Trivy's fields"""
    pre = "Src" if p.get("SrcVersion") else ""
    epoch, up, rev = p.get(pre + "Epoch"), p.get(pre + "Version"), p.get(pre + "Release")
    if not isinstance(up, str):
        return ""
    return f"{f'{epoch}:' if isinstance(epoch, int) and epoch else ''}{up}{f'-{rev}' if isinstance(rev, str) and rev else ''}"


def _kernel_packages(res: dict) -> dict[str, tuple[str, str]]:
    """{package: (its source package, the source's version)} of the kernel's packages in an os-pkgs result: the names
    KERNEL matches and every other package of their sources (linux-aws-headers-6.8.0-1008)"""
    pkgs = {}
    for p in res.get("Packages") or []:
        if isinstance(p, dict) and isinstance(p.get("Name"), str) and isinstance(p.get("SrcName") or p["Name"], str):
            pkgs[p["Name"]] = (p.get("SrcName") or p["Name"], _src_version(p))
    sources = {src for name, (src, _) in pkgs.items() if KERNEL.match(name) and not _NOT_KERNEL_SOURCE.match(src)}
    return {name: sv for name, sv in pkgs.items() if KERNEL.match(name) or sv[0] in sources}


def ubuntu_os(report: dict) -> dict | None:
    """the os-pkgs result of Trivy's report when the OS is Ubuntu: the one whose kernel kiz judges"""
    return next((r for r in report.get("Results") or [] if isinstance(r, dict) and r.get("Class") == "os-pkgs"
                 and r.get("Type") == "ubuntu"), None)


def _bootable(kernel: dict[str, tuple[str, str]], flavour: str) -> dict[str, tuple[str, str]]:
    """{ABI: (source, version)} of the installed kernels of the flavour that can boot: their modules and an image"""
    out = {}
    for name, sv in kernel.items():
        abi = name.removeprefix(_MODULES)
        m = _ABI.fullmatch(abi)
        if (abi != name and m and m[1] == flavour
                and {f"linux-image-{abi}", f"linux-image-unsigned-{abi}"} & kernel.keys()):
            out[abi] = sv
    return out


def _named(v) -> bool:
    """a vulnerability of Trivy's report with the fields kiz reads of the types Trivy writes"""
    return (isinstance(v, dict) and all(isinstance(v.get(k), str) for k in ("VulnerabilityID", "PkgName", "Severity"))
            and all(isinstance(v.get(k, ""), str) for k in ("FixedVersion", "InstalledVersion")))


def _running_cves(res: dict, kernel: dict[str, tuple[str, str]], running: tuple[str, str]) -> list[dict]:
    """the High/Critical vulnerabilities with a fix Trivy names on the running kernel's packages, each CVE once: named
    on several packages, with its latest fix and its highest severity"""
    by_cve: dict[str, dict] = {}
    for v in res.get("Vulnerabilities") or []:
        if not (_named(v) and kernel.get(v["PkgName"]) == running and SEV.get(v["Severity"]) and v.get("FixedVersion")):
            continue
        old = by_cve.setdefault(v["VulnerabilityID"], v)
        if old is not v:
            by_cve[v["VulnerabilityID"]] = {
                **old, "FixedVersion": max(old["FixedVersion"], v["FixedVersion"], key=_by_version),
                "Severity": "CRITICAL" if "CRITICAL" in (old["Severity"], v["Severity"]) else old["Severity"]}
    return list(by_cve.values())


def kernel_findings(report: dict, release: str, asset: str, group: str) -> tuple[list[dict], bool, str]:
    """(cards, known, said) of the kernel an Ubuntu server runs (release: its uname -r), from Trivy's report of its OS
    packages. Each CVE once, on the card of what fixes it:
    - the newest bootable kernel is of another line (linux-aws-7.0 beside linux-aws 6.8): the install when Trivy
      names the CVE on it, else the card saying kiz judges again after the restart (kiz does not read GRUB, so which
      kernel boots is not known; Trivy runs with --ignore-unfixed: "not named" may be fixed, not affected or not
      fixed yet);
    - else an installed bootable kernel of the same source has the fix: the restart;
    - else the install.
    known is False when the running kernel's packages are not in the list: no card then, which is not "no
    vulnerability". said is what the ledger says beside the OS packages: why the kernel was not judged, or ''."""
    res = ubuntu_os(report)
    if res is None:
        other_os = any(isinstance(r, dict) and r.get("Class") == "os-pkgs" for r in report.get("Results") or [])
        return [], True, KERNEL_NOT_UBUNTU if other_os else ""
    kernel = _kernel_packages(res)
    own = [kernel[n] for n in sorted(kernel) if release and n.endswith(f"-{release}")
           and not _NOT_KERNEL_SOURCE.match(kernel[n][0])]
    src, version = kernel.get(f"{_MODULES}{release}", own[0]) if own else ("", "")
    if not version:
        return [], False, KERNEL_UNKNOWN if release else KERNEL_NOT_SENT
    flavour = _ABI.fullmatch(release)
    bootable = _bootable(kernel, flavour[1]) if flavour else {}
    newest = max([v for s, v in bootable.values() if s == src] + [version], key=_by_version)
    other = max(((abi, sv) for abi, sv in bootable.items() if sv[0] != src and deb_cmp(sv[1], newest) > 0),
                key=lambda x: _by_version(x[1][1]), default=None)
    # {CVE: its latest fix} of those Trivy names on the kernel that boots next
    on_other: dict[str, str] = {}
    for v in res.get("Vulnerabilities") or []:
        if other and _named(v) and kernel.get(v["PkgName"]) == other[1]:
            on_other[v["VulnerabilityID"]] = max(on_other.get(v["VulnerabilityID"], ""), v.get("FixedVersion", ""),
                                                 key=_by_version)
    restart, newer, install = [], [], []
    for v in _running_cves(res, kernel, (src, version)):
        if other:
            (install if v["VulnerabilityID"] in on_other else newer).append(v)
        else:
            (restart if deb_cmp(newest, v["FixedVersion"]) >= 0 else install).append(v)
    meta = sorted(p["Name"] for p in res.get("Packages") or [] if isinstance(p, dict) and isinstance(p.get("Name"), str)
                  and DEB_NAME.fullmatch(p["Name"]) and str(p.get("SrcName") or "").startswith("linux-meta"))
    k = _KernelCard(asset, group, release, src, version)
    cards = []
    if install:
        cards.append(k.install(install, meta, other, max((on_other[v["VulnerabilityID"]] for v in install), key=_by_version)
                               if other else ""))
    if newer:
        cards.append(k.newer(newer, other))
    if restart:
        cards.append(k.restart(restart, newest))
    return cards, True, ""


_RESTART = [step("止めても困らない時間帯に再起動します。", "sudo reboot", sources.REBOOT),
            sources.REBOOT_STEPS[-1]]
_LIVEPATCH = "Livepatch で当てた修正は見ていません。"


class _KernelCard:
    """the three kernel cards of one server running `release` (source src at version)"""

    def __init__(self, asset: str, group: str, release: str, src: str, version: str):
        self.asset, self.group, self.release, self.src, self.version = asset, group, release, src, version
        self.running = f"{release}（{src} {version}）"

    def install(self, vulns: list[dict], meta: list[str], other: tuple[str, tuple[str, str]] | None, other_fixed: str) -> dict:
        if other:   # the meta packages bring the newer line's kernel: its fix is the one to install
            abi, (other_src, other_version) = other
            fix = f"{other_src} {other_fixed} 以上" if other_fixed else f"{other_src} の新しい版"
            cause = (f"{self.asset} はカーネル {self.running}で動いていて、この脆弱性があります。"
                     f"入っている中でいちばん新しいカーネル {abi}（{other_src} {other_version}）にも、"
                     f"Trivy はこの脆弱性を出しています（修正版は {fix}）。")
        else:
            fixed = max((v["FixedVersion"] for v in vulns), key=_by_version)
            cause = f"{self.asset} はカーネル {self.running}で動いていて、修正版（{self.src} {fixed} 以上）が入っていません。"
        first = (step("カーネルをアップデートしてください", "sudo apt-get update && sudo apt-get install --only-upgrade --no-remove "
                      + " ".join(meta), sources.APT_GET)
                 if meta else
                 {"text": "カーネルのメタパッケージ（linux-generic、linux-aws など）が入っていないため、kiz はコマンドを出せません。"
                          "apt で新しいカーネルのパッケージを入れます。", "cmd": ""})
        return self._card("vuln|kernel", vulns, {
            "title": "カーネルに脆弱性（修正版が入っていない）", "where": f"{self.asset}（カーネル {self.release}）",
            "next": "カーネルの修正版を入れて再起動する",
            "cause": f"{cause}{_LIVEPATCH}",
            "causeMany": "{n} 台で、動いているカーネルの修正版が入っていません。台ごとのカーネルは「対象」を見てください。",
            "steps": [first] + _RESTART})

    def newer(self, vulns: list[dict], other: tuple[str, tuple[str, str]]) -> dict:
        abi, (other_src, other_version) = other
        return self._card("vuln|kernel|newer", vulns, {
            "title": "カーネルに脆弱性（再起動したら、新しいカーネルで判定し直す）",
            "where": f"{self.asset}（カーネル {self.release} → {abi}）",
            "next": "新しいカーネルを導入してください",
            "cause": f"{self.asset} はカーネル {self.running}で動いていて、この脆弱性があります。"
                     f"入っている中でいちばん新しいカーネルは {abi}（{other_src} {other_version}）です。"
                     "Ubuntu は初期設定では、再起動するといちばん新しいカーネルで動きます。"
                     "更新後、kiz の報告を確認してください",
            "causeMany": "{n} 台で、動いているカーネルに脆弱性があります。入っているもっと新しいカーネルで再起動したあとに、"
                         "kiz が判定し直します。",
            "steps": [_RESTART[0], {"text": "動いているカーネルを確かめます（入っているいちばん新しいカーネルは「対象」に書いてあります）。",
                                    "cmd": "uname -r"},
                      {"text": "更新後、kiz の報告を確認してください", "cmd": ""}]})

    def restart(self, vulns: list[dict], newest: str) -> dict:
        return self._card("vuln|kernel|reboot", vulns, {
            "title": "カーネルの脆弱性（修正版は入っていて再起動待ち）",
            "where": f"{self.asset}（カーネル {self.release} → {self.src} {newest}）",
            "next": "メンテナンス時間に再起動する",
            "cause": f"修正版のカーネル（{self.src} {newest}）は入っていますが、再起動していないため {self.running}で動いています。"
                     f"{_LIVEPATCH}",
            "causeMany": "{n} 台で、カーネルの修正版は入っていますが、再起動していないため古いカーネルで動いています。",
            "steps": _RESTART})

    def _card(self, key: str, vulns: list[dict], words: dict) -> dict:
        every = sorted(vulns, key=lambda v: (-(cvss.score(v) or 0), v.get("Severity") != "CRITICAL", v["VulnerabilityID"]))
        lines = [f"{v['VulnerabilityID']:<16} {v.get('Severity'):<8} CVSS {cvss.score(v) if cvss.score(v) is not None else '-':>3}"
                 f"  {str(v.get('Title') or '')[:90]}" for v in every[:8]]
        if len(every) > len(lines):
            lines.append(f"…ほか {len(every) - len(lines)} 件")
        return {"id": _id(self.asset, key), "kind": "vuln", "asset": self.asset, "assetGroup": self.group, "key": key,
                "level": "critical" if any(v.get("Severity") == "CRITICAL" for v in vulns) else "high",
                # not "gone means fixed": a CVE may move to another kernel card, and Trivy runs with --ignore-unfixed
                "verify": "再起動後、kiz の報告を確認してください",
                **words, "nextMany": words["next"], "evidence": lines,
                "sw": [[self.src, self.version]], "scope": "", "cvss": cvss.highest(vulns), "cves": _cves(vulns)}
