"""Docker in the apps: Dockerfile / compose misconfigurations and vulnerable images.

scan-host collects each app's Dockerfiles and compose files and (if the SSH user may run
`docker ps`) the running containers. On kiz server, `./kiz scan-ingest` runs
`trivy config` on each app and `trivy image` on every image found here (base images in FROM
lines and running containers; Trivy pulls them from their registry, no Docker socket).
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import shlex
from pathlib import Path

from .. import sources
from ..sources import step
from . import cvss

SEV = {"CRITICAL": "critical", "HIGH": "high"}
RANK = {"critical": 3, "high": 2}
DOCKERFILE = re.compile(r"(^|[./_-])(dockerfile|containerfile)([._-].*)?$", re.I)
COMPOSE = re.compile(r"^(docker-)?compose([._-].*)?\.ya?ml$", re.I)

# Registries kiz server lets Trivy pull a target's images from; config/kiz.toml [images] registries adds more.
DEFAULT_REGISTRIES = ("docker.io", "ghcr.io", "gcr.io", "quay.io", "public.ecr.aws", "mcr.microsoft.com", "registry.k8s.io")
_DOCKER_HUB = ("index.docker.io", "registry-1.docker.io")   # Docker's other names of docker.io
_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?"
_PORT = r"(?::(?:6553[0-5]|655[0-2][0-9]|65[0-4][0-9]{2}|6[0-4][0-9]{3}|[1-5][0-9]{4}|[1-9][0-9]{0,3}))?"
REGISTRY = re.compile(rf"(?:{_LABEL}(?:\.{_LABEL})*|\[(?P<ipv6>[0-9A-Fa-f:.]+)\]){_PORT}", re.ASCII)   # name[:port], [IPv6][:port]
# Docker's grammar of the rest (distribution/reference): lowercase path components, a tag, a digest
_COMPONENT = r"[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*"
_NAME = re.compile(rf"(?P<path>{_COMPONENT}(?:/{_COMPONENT})*)(?::[A-Za-z0-9_][A-Za-z0-9_.-]{{0,127}})?"
                   r"(?:@(?:sha256:[0-9a-f]{64}|sha512:[0-9a-f]{128}))?", re.ASCII)
REF_MAX = 512
REPOSITORY_MAX = 255   # the registry and the path, as Docker and Trivy count them
SHOWN_MAX = 30   # images said not checked on the 台帳, one line each


def is_registry(text: str) -> bool:
    """A registry's name[:port] (or [IPv6 address][:port]), as an image name starts with it."""
    m = REGISTRY.fullmatch(text)
    if not m or not m["ipv6"]:
        return bool(m)
    try:
        ipaddress.IPv6Address(m["ipv6"])
    except ValueError:
        return False
    return True


def registry_of(ref: str) -> str | None:
    """The registry Trivy pulls ref from, or None when ref is no image reference. As Docker: the first part is a
    registry only with a "." or ":" in it, or as localhost; otherwise the image is Docker Hub's."""
    if not isinstance(ref, str) or len(ref) > REF_MAX:
        return None
    first, slash, rest = ref.partition("/")
    host, name = (first, rest) if slash and ("." in first or ":" in first or first == "localhost") else ("docker.io", ref)
    m = _NAME.fullmatch(name)
    if not is_registry(host) or not m or len(f"{host}/{m['path']}") > REPOSITORY_MAX:
        return None
    host = host.lower()
    return "docker.io" if host in _DOCKER_HUB else host


def refusal(ref: str, allowed=()) -> tuple[str, str] | None:
    """Why kiz server does not give ref to Trivy: ("form", "") when it is no image reference (Trivy could read it as
    an option), ("registry", <registry>) when the registry is not allowed; None when it may be scanned."""
    host = registry_of(ref)
    if host is None:
        return "form", ""
    if host in DEFAULT_REGISTRIES or host in {a.lower() for a in allowed}:
        return None
    return "registry", host


def printable(text: str, limit: int = 200) -> str:
    """A target's name shown on a terminal or the 台帳: no control characters (they could drive the terminal)."""
    text = "".join(c if c.isprintable() else "?" for c in str(text))
    return text if len(text) <= limit else text[:limit] + "…"


def _id(*parts) -> str:
    return hashlib.sha1("|".join(map(str, parts)).encode(), usedforsecurity=False).hexdigest()[:12]   # an id, not a secret


def is_docker_file(name: str) -> bool:
    return bool(DOCKERFILE.search(name) or COMPOSE.match(name))


def from_images(text: str) -> list[str]:
    """Images in FROM lines; build stages (FROM build), ${VARS} and scratch are skipped."""
    stages, out = set(), []
    for line in text.splitlines():
        m = re.match(r"^\s*FROM\s+(?:--\S+\s+)*(\S+)(?:\s+AS\s+(\S+))?", line, re.I)
        if not m:
            continue
        ref, alias = m.group(1), m.group(2)
        if alias:
            stages.add(alias.lower())
        if "$" in ref or ref.lower() in stages or ref.lower() == "scratch" or ref in out:
            continue
        out.append(ref)
    return out


def app_docker(adir: Path) -> dict | None:
    """{"files": [...], "images": [...]} for one collected app folder, or None without Docker files."""
    files = sorted(str(p.relative_to(adir)) for p in adir.rglob("*") if p.is_file() and is_docker_file(p.name))
    if not files:
        return None
    images: list[str] = []
    for f in files:
        if DOCKERFILE.search(Path(f).name):
            for ref in from_images((adir / f).read_text(errors="replace")):
                if ref not in images:
                    images.append(ref)
    return {"files": files, "images": images}


def images_in_bundle(bundle: Path, allowed=()) -> dict[str, list[str]]:
    """Every image to scan -> the places that use it (Dockerfile paths on the server, running containers): those of
    the registries kiz server may pull from (DEFAULT_REGISTRIES and allowed)."""
    return {ref: places for ref, places in _image_places(bundle)[0].items() if refusal(ref, allowed) is None}


def refused_images(bundle: Path, allowed=()) -> dict[str, tuple[list[str], tuple[str, str]]]:
    """The images images_in_bundle leaves out -> (their places, refusal())."""
    out = {}
    for ref, places in _image_places(bundle)[0].items():
        why = refusal(ref, allowed)
        if why:
            out[ref] = (places, why)
    return out


def unchecked_images(bundle: Path) -> dict[str, tuple[list[str], tuple[str, str]]]:
    """The images of a scan bundle Trivy gave no result for -> (their places, why): ("failed", "") when Trivy could
    not pull it, else refusal() (./kiz scan-ingest gave Trivy only the others, trivy/images.json). A bundle without
    that index went through no image scan: nothing here."""
    index = bundle / "trivy/images.json"
    try:
        entries = json.loads(index.read_text() or "[]") if index.exists() else None
    except ValueError:
        entries = []
    if entries is None:
        return {}
    ok = {e.get("ref"): bool(e.get("ok")) for e in entries if isinstance(e, dict)} if isinstance(entries, list) else {}
    out = {}
    for ref, places in _image_places(bundle)[0].items():
        if ref in ok:
            if not ok[ref]:
                out[ref] = (places, ("failed", ""))
        else:
            out[ref] = (places, refusal(ref) or ("failed", ""))
    return out


def unchecked_lines(unchecked: dict[str, tuple[list[str], tuple[str, str]]]) -> list[str]:
    """unchecked_images as the 台帳 says them: the image, where it is used, and why it was not checked."""
    lines = []
    for ref, (places, (why, host)) in sorted(unchecked.items()):
        where = "、".join(printable(p, 120) for p in places[:3]) + (f" ほか {len(places) - 3} か所" if len(places) > 3 else "")
        reason = {"form": "イメージの名前の形ではありません（Trivy のオプションとして読まれうるため、渡していません）",
                  "failed": "Trivy がレジストリから取れませんでした（非公開のレジストリか、その場でビルドしただけのイメージ）",
                  }.get(why) or (f"レジストリ {printable(host, 120)} は、kiz server が取りに行ってよいレジストリではありません。"
                                 "信用できるなら、kiz server の config/kiz.toml の [images] registries に足して、もう一度検査します")
        lines.append(f"{printable(ref)}（{where}）：{reason}")
    return lines[:SHOWN_MAX] + ([f"…ほか {len(lines) - SHOWN_MAX} 件"] if len(lines) > SHOWN_MAX else [])


def _image_places(bundle: Path) -> tuple[dict[str, list[str]], dict[str, str]]:
    """Every image a bundle names (whether it may be scanned or not) -> its places, and each Dockerfile place -> the
    folder of the app it belongs to."""
    meta = json.loads((bundle / "meta.json").read_text())
    refs: dict[str, list[str]] = {}
    owners: dict[str, str] = {}
    for app, base in (meta.get("apps") or {}).items():
        adir = bundle / "apps" / app
        if not adir.is_dir():
            continue
        for p in sorted(adir.rglob("*")):
            if p.is_file() and DOCKERFILE.search(p.name):
                for ref in from_images(p.read_text(errors="replace")):
                    place = f"{base}/{p.relative_to(adir)}"
                    # an app and its sub-project can both hold the same Dockerfile: one place
                    if place not in refs.get(ref, []):
                        refs.setdefault(ref, []).append(place)
                    # an app and its sub-project both hold it: it is the sub-project's (the deepest folder)
                    if len(base) > len(owners.get(place, "")):
                        owners[place] = base
    for c in (meta.get("info") or {}).get("containers") or []:
        ref = str(c.get("image") or "")
        if ref and not ref.startswith("sha256:"):   # an image id: no name to pull it by
            refs.setdefault(ref, []).append(f"コンテナ {c.get('name') or '?'}")
    return refs, owners


def config_findings(report: dict, asset: str, group: str, base: str, app: str) -> list[dict]:
    """trivy config results: failed HIGH / CRITICAL checks of Dockerfiles and compose files."""
    out = []
    for res in report.get("Results") or []:
        target = res.get("Target", "")
        for m in res.get("Misconfigurations") or []:
            level = SEV.get(m.get("Severity", ""))
            if not level or m.get("Status") != "FAIL":
                continue
            line = (m.get("CauseMetadata") or {}).get("StartLine")
            where = f"{base}/{target}" + (f":{line}" if line else "")
            title = m.get("Title") or m.get("ID", "")
            out.append({
                "id": _id(asset, "config", where, m.get("ID")), "kind": "config", "level": level, "asset": asset,
                "assetGroup": group, "key": f"config|{m.get('ID')}", "title": f"Docker の設定：{title}", "where": where,
                "next": "Dockerfile / compose を直してビルドし直す", "nextMany": "Dockerfile / compose を直してビルドし直す",
                "cause": f"{app} の {target} が Trivy の {m.get('ID')}（{title}）に当てはまります。",
                "causeMany": f"{{n}} か所の Dockerfile / compose が Trivy の {m.get('ID')}（{title}）に当てはまります。",
                "evidence": [f"{where}  {m.get('ID')}  {title}"] + ([m["Message"]] if m.get("Message") else []),
                "steps": [{"text": m.get("Resolution") or "Trivy の説明に沿って直します。", "cmd": ""},
                          step("直したらビルドし直して、入れ替えます。",
                               f"cd {shlex.quote(base)} && docker compose build --pull && docker compose up -d", sources.DOCKER_BUILD)],
                "verify": "次の検査でこの項目が消えれば完了です。", "scope": base, "sw": [], "app": base,
            })
    return out


def _repo(ref: str) -> str:
    """nginx:1.27-alpine -> nginx, ghcr.io/org/app@sha256:.. -> ghcr.io/org/app"""
    ref = ref.split("@", 1)[0]
    head, _, tail = ref.rpartition(":")
    return head if head and "/" not in tail else ref


def image_findings(report: dict, ref: str, places: list[str], asset: str, group: str,
                   owners: dict[str, str] | None = None) -> list[dict]:
    """trivy image results -> one finding per place that uses the image (fixable HIGH / CRITICAL only).
    owners: Dockerfile place -> its app's folder (the finding is that app's; a running container is the host's)."""
    vulns = [v for r in report.get("Results") or [] for v in r.get("Vulnerabilities") or []
             if SEV.get(v.get("Severity", "")) and v.get("FixedVersion")]
    if not vulns:
        return []
    crit = sum(v["Severity"] == "CRITICAL" for v in vulns)
    level = "critical" if crit else "high"
    counts = f"Critical {crit}・High {len(vulns) - crit}"
    # the highest CVSS first, like the package cards (cvss>=9 narrows the cards: the lines say which)
    def line(v):
        score = cvss.score(v)
        return (f"{v['PkgName']:<16} {v['Severity']:<8} CVSS {score if score is not None else '-':>3} "
                f"{v['VulnerabilityID']}  {(v.get('Title') or '')[:70]}")
    lines = [line(v) for v in sorted(vulns, key=lambda v: (-(cvss.score(v) or 0), v["Severity"] != "CRITICAL",
                                                           v["VulnerabilityID"]))[:8]]
    if len(vulns) > 8:
        lines.append(f"…ほか {len(vulns) - 8} 件")
    repo = _repo(ref)
    from .build import _cves   # build imports this module
    cves = _cves(vulns)
    out = []
    for place in places:
        scope = place.rsplit("/", 1)[0] if place.startswith("/") else ""
        container = place.startswith("コンテナ ")
        if container and asset == "kiz server" and place.startswith("コンテナ kiz-"):
            out.append({**_kiz_part(vulns, ref, place, asset, group, level, counts), "cves": cves})
            continue
        steps = [{"text": f"{repo} の新しいタグ（修正の入った版）にします。" + ("Dockerfile の FROM を書き換えます。" if not container else ""), "cmd": ""},
                 step("ベースイメージを取り直してビルドし、入れ替えます。",
                      f"cd {shlex.quote(scope)} && docker compose build --pull && docker compose up -d", sources.DOCKER_BUILD)
                 if scope else
                 step("タグを変えないとき（latest のように、同じタグの中身が新しくなるもの）は、同じタグの新しいイメージを取り直し、コンテナを作ったときの方法（docker compose か docker run）で作り直します。",
                      f"docker pull {shlex.quote(ref)}", sources.DOCKER_PULL)]
        owner = {"app": (owners or {})[place]} if place in (owners or {}) else {}
        out.append({
            **owner, "image": ref,
            "id": _id(asset, "image", place, ref), "kind": "vuln", "level": level, "asset": asset, "assetGroup": group,
            "key": f"vuln|image|{repo}", "title": f"コンテナイメージ {repo} に脆弱性", "where": f"{place}（{ref}）",
            "next": f"{repo} を新しいタグにしてビルドし直す", "nextMany": f"{repo} を新しいタグにしてビルドし直す",
            "cause": f"{place} が使う {ref} に、修正版のある脆弱性があります（{counts}）。",
            "causeMany": f"{{n}} か所で、{repo} のイメージに修正版のある脆弱性があります。版と件数は「対象」を見てください。",
            "evidence": [f"{ref}: {counts}"] + lines, "steps": steps,
            "verify": "ビルドし直したあとの検査でこの項目が消えれば完了です。", "scope": scope, "sw": [],
            "cvss": cvss.highest(vulns), "cves": cves,
        })
    return out


def _kiz_part(vulns, ref, place, asset, group, level, counts) -> dict:
    """kiz's own container on kiz server (kiz-zabbix-db-1 ...): its version is kiz's (versions.env), so a new
    kiz fixes it; pulling the same tag again changes nothing. A card of its own, with kiz's steps."""
    shown = ref.split("@", 1)[0]   # tag@digest since 2026-11-21: the same card as by its tag, and its version shown
    return {
        "image": ref,   # a later scan that cannot read this image keeps the card (findings.merge_host)
        "id": _id(asset, "kiz-image", place, shown), "kind": "vuln", "level": level, "asset": asset, "assetGroup": group,
        # one card holds every part (each a different image): each place says its own image's counts, and no
        # image's CVE list stands for all of them
        "key": "vuln|kiz-image", "title": "kiz の部品に脆弱性",
        "where": f"{place}（{shown}: {counts}、最高 CVSS {cvss.highest(vulns) or '-'}）",
        "next": "kiz の新しい版で直っているかを確かめる", "nextMany": "kiz の新しい版で直っているかを確かめる",
        "cause": f"kiz の部品 {place} が使う {shown} に、修正版のある脆弱性があります（{counts}）。版は kiz が決めています。",
        "causeMany": "kiz の部品 {n} か所のイメージに、修正版のある脆弱性があります。部品と件数は「対象」を見てください。",
        "evidence": ["部品ごとのイメージの版と件数は「対象」を見てください。版は kiz の versions.env で決まっています。"],
        "steps": [{"text": "kiz の新しい版で、部品の版が上がるかを確かめます（何も変えません）。", "cmd": "./kiz update --dry-run"},
                  {"text": "上がるなら、kiz を新しくします。上がらなければ、kiz の次の版を待ちます。", "cmd": "./kiz update"}],
        "verify": "kiz を新しくしたあとの検査でこの項目が消えれば完了です。", "scope": "", "sw": [],
        "cvss": cvss.highest(vulns),
    }


def bundle_findings(bundle: Path, meta: dict, asset: str, group: str) -> list[dict]:
    """All Docker findings of one host scan bundle (config per app, then every scanned image)."""
    findings: list[dict] = []
    for app, base in (meta.get("apps") or {}).items():
        rep = bundle / f"trivy/config-{app}.json"
        if rep.exists():
            findings += config_findings(json.loads(rep.read_text() or "{}"), asset, group, base, app)
    index = bundle / "trivy/images.json"
    if index.exists():
        places, owners = _image_places(bundle)
        for entry in json.loads(index.read_text() or "[]"):
            rep = bundle / "trivy" / str(entry.get("file", ""))
            if entry.get("ok") and rep.is_file() and entry.get("ref") in places:
                findings += image_findings(json.loads(rep.read_text()), entry["ref"], places[entry["ref"]], asset, group,
                                           owners)
    return findings
