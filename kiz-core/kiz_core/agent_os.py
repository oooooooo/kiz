"""The OS packages each server's kiz agent sends (docs/decisions.md 78.), as findings of the source "kiz-agent-os": the
vulnerabilities Trivy's rootfs scan finds in them, the packages for the dashboard's search and the OS's end of life (the
same judgement as a PC's SSH scan, findings/build.py). The run is the one agent_apps takes (agent_files.latest): its OS
list is written beside its apps (in/<agent id>/<run>/os/) and scanned by the same container
(out/<agent id>/<run>.os.json, or .os.failed).

What could not be checked keeps the cards shown before, and the ledger says why. Of this look and a PC's SSH scan of the
same server, the dashboard shows the newer (findings.load_all)."""
from __future__ import annotations

import datetime as dt
import logging
import shlex

from . import agent_files
from .findings import build

log = logging.getLogger(__name__)

SOURCE = "kiz-agent-os"              # findings/kiz-agent-os.json
GROUP = "サーバ"
FACT = "kiz agent の OS の検査"
SAID = {
    "scanned": "OS のパッケージ {n} 件を検査しました（kiz agent の報告：{said}）",
    "scanning": "kiz server で OS のパッケージの検査を待っています（数分かかります）。前の結果を出しています",
    "scan_failed": "kiz server で OS のパッケージの検査に失敗しました（1 時間ごとに検査し直します）。前の結果を出しています",
    "not_written": "kiz server のディスクに検査の材料を書けませんでした。前の結果を出しています",
    "unreadable": "OS のパッケージの一覧を読めませんでした。前の結果を出しています",   # the kiz agent could not
    "none": "パッケージのデータベース（dpkg、rpm）がありません",
    "no_report": "kiz agent から、使える OS のパッケージの一覧がまだ届いていません（アプリを読めなかった実行の一覧は使いません。台帳の kiz agent の状態を見てください）",
    "file_unread": "kiz server が今、この台の kiz agent の報告を読めません。前の結果を出しています",
    "unsupported": "この OS（rpm）のパッケージは、kiz agent ではまだ検査しません",
    "old_agent": "kiz agent が古い版のため、OS のパッケージの一覧を送りません。PC で ./kiz scan <対象> を実行すると、版が上がります",
    "failed": "kiz agent が OS のパッケージの一覧を作れませんでした。前の結果を出しています",
    "too_big": "OS のパッケージの一覧が大きすぎて（5 MB を超える）、kiz agent では送れませんでした",
    "over_limit": "1 回の報告の行の上限を超えるため、kiz agent は OS のパッケージの一覧を送れませんでした",
    "bad": "kiz agent の OS の一覧の行が、kiz agent の形ではありませんでした。使っていません",
}


# The states ./kiz scan <name> gets around: it reads the package database with no 5 MB limit, outside the agent's
# lines, and rpm too. Not a list the agent (root) could not read: the ssh user reads less.
PC_SCAN_STATES = {"too_big", "over_limit", "unsupported"}
# the newer look is the one shown: findings.newest_os
PC_SCAN_HINT = ("PC の kiz のフォルダで ./kiz scan {name} を実行すると、kiz agent を通さずに OS を検査します"
                "（kiz agent の結果より新しければ、その結果を画面に出します）")


def _said(state: str, name: str) -> str:
    """The ledger's words for a state other than scanned.

    name is the kiz agent's: the ssh name ./kiz scan took (wazuh._AGENT_NAME), kiz-server for kiz server's own."""
    text = SAID.get(state, SAID["no_report"])
    if state not in PC_SCAN_STATES:
        return text
    return f"{text}。{PC_SCAN_HINT.format(name=shlex.quote(name))}"




def _has_os(report: dict) -> bool:
    """Trivy found the OS and listed its packages (--list-all-pkgs): a report without them says nothing of them."""
    return any(isinstance(r, dict) and r.get("Class") == "os-pkgs" and isinstance(r.get("Packages"), list) and r["Packages"]
               for r in report.get("Results") or [])


def _checked(report: dict) -> dict:
    """The report with the vulnerabilities of packages whose name is not of Debian's grammar left out: the server
    names its packages, and a name that reads as an option must not reach a command an operator copies."""
    results = []
    for r in report.get("Results") or []:
        if isinstance(r, dict) and isinstance(r.get("Vulnerabilities"), list):
            r = {**r, "Vulnerabilities": [v for v in r["Vulnerabilities"] if isinstance(v, dict)
                                          and isinstance(v.get("PkgName"), str) and build.DEB_NAME.fullmatch(v["PkgName"])]}
        results.append(r)
    return {**report, "Results": results}


def findings(states: dict[str, dict | None], db, tz: dt.tzinfo | None = None, previous: dict | None = None,
             today: dt.date | None = None) -> dict:
    """The servers' OS packages as a findings result. states: agent_apps.states (each with "os": the OS state,
    "os_report", "os_release")."""
    from .agent_apps import newest_states
    old = previous or {}
    newest, unread = newest_states(states)
    out, inventory, assets = [], [], []
    for asset, (aid, st) in sorted(newest.items()):
        old_f = [f for f in old.get("findings") or [] if f.get("agent") == aid]
        old_inv = [i for i in old.get("inventory") or [] if i.get("agent") == aid]
        old_a = next((a for a in old.get("assets") or [] if a.get("agent") == aid), None) or {}
        state = st["os"]
        entry = {"name": asset, "group": GROUP, "agent": aid}
        if state == "scanned":
            try:
                report = _checked(st["os_report"])
                if not _has_os(report):
                    raise ValueError("no OS in Trivy's report")
                found = build.vuln_findings(report, asset, GROUP, "", None)
                kernel, kernel_known, kernel_said = build.kernel_findings(report, st.get("kernel") or "", asset, GROUP)
                found += kernel
                inv = []
                pair = build.os_eol(db, st.get("os_release") or "", asset, GROUP, today)
                if pair:
                    if pair[0]:
                        found.append(pair[0])
                    if pair[1]:
                        inv.append(pair[1])
                packages = build.os_packages(report)
            except (OSError, ValueError, TypeError, KeyError, AttributeError) as e:
                log.warning("the kiz agent's OS packages of agent %s: not shown: %s: %s", aid, type(e).__name__, e)
                state = "scan_failed"
        if state == "scanned":
            # as old as the run's first line kiz server received: a list whose last line came late is not newer than
            # a PC scan made after the agent looked (the agent's own clock is the server's word, not trusted)
            result = st["latest"]["result"]
            when = dt.datetime.fromtimestamp(float(result.get("first") or result["at"]), dt.timezone.utc).astimezone(tz)
            at = when.isoformat(timespec="seconds")
            out += [{**f, "agent": aid, "checked": at} for f in found]
            inventory += [{**i, "agent": aid} for i in inv]
            n = len(packages[0]) if packages else 0
            said = SAID["scanned"].format(n=n, said=when.strftime("%Y-%m-%d %H:%M"))
            if not kernel_known:   # the cards of the kernel last known stay, as what could not be checked does
                out += [f for f in old_f if f.get("key") in build.KERNEL_KEYS]
            if kernel_said:
                said = f"{said}。{kernel_said}"
            entry.update(collected=at, osAt=at, info={FACT: said})
            # findings.newest_os: the newer judgement's kernel cards are shown (unknown: the kept cards' one)
            kernel_at = at if kernel_known and build.ubuntu_os(report) is not None else old_a.get("kernelAt")
            if kernel_at:
                entry["kernelAt"] = kernel_at
            if packages:
                entry["packages"] = packages[0]
                entry["packagesAt"] = at
                if packages[1]:
                    entry["packagesCut"] = packages[1]
        else:
            out += old_f
            inventory += old_inv
            for k in ("collected", "osAt", "packages", "packagesAt", "packagesCut", "kernelAt"):
                if k in old_a:
                    entry[k] = old_a[k]
            entry["info"] = {FACT: _said(state, st["name"])}
        pending = st["latest"].get("pending")
        if pending:   # a newer run than the one shown: not whole yet, never whole, or not readable
            said = agent_files.PENDING_SAID[pending]
            if state == "scanned" or state in PC_SCAN_STATES:   # still true, and its way around still helps
                entry["info"][FACT] = f"{entry['info'][FACT]}。{said}"
            else:
                entry["info"][FACT] = said
            state = pending
        entry["osState"] = state
        assets.append(entry)
    shown = {a["name"] for a in assets}
    assets += [{**a, "osState": "unreadable", "info": {FACT: SAID["file_unread"]}}
               for a in old.get("assets") or [] if a.get("agent") in unread and a.get("name") not in shown]
    out += [f for f in old.get("findings") or [] if f.get("agent") in unread and f.get("asset") not in shown]
    inventory += [i for i in old.get("inventory") or [] if i.get("agent") in unread and i.get("asset") not in shown]
    times = [a["osAt"] for a in assets if a.get("osAt")]
    return {"source": SOURCE, "group": GROUP, "collected": max(times) if times else dt.datetime.now(tz).isoformat(timespec="seconds"),
            "findings": out, "inventory": inventory, "assets": assets}
