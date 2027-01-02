"""./kiz scan with no target: every target on one line, and the command that fixes what is missing.

Targets are the stored scans (servers and AWS accounts) and the Wazuh agents registered on kiz server.
A problem is something kiz cannot check there yet: no agent, an agent that does not connect, apps never
given, or a scan that has grown old. The command is always one ./kiz scan (or ./kiz install for kiz
server's own agent), which then says the rest.
"""

from __future__ import annotations

import datetime
import hashlib
import json
import os
import re
import shlex
from pathlib import Path

from .zabbix import hostkey, wazuhmon

STALE_DAYS = 7          # a daily check is expected; a week without one is said
KIZ_AGENT_VERSION = "5"  # the "agent" of scripts/kiz-agent's done line (2: the server's own line too; 3: its apps' files in the form kiz-core scans; 4: its OS package list;
# 5: set up with the Wazuh agent taking no commands from its manager)
# the done line's statuses of a kiz agent that looked at nothing: why, and whether running its line again fixes it
CANNOT_LOOK = {
    "no_scanner": ("Betterleaks is not installed (the line could not download it from github.com)", True),
    "bad_hash": ("its files changed after the line put them there", True),
    "no_isolation": ("this server cannot run Betterleaks without network and as each app's owner (unshare and setpriv)", False),
    "no_key": ("it could not write /var/lib/kiz-agent", False),
    "no_state": ("it could not write /var/lib/kiz-agent", False),
}
KIZ_AGENT_HOURS = 26    # the kiz agent runs once a day at a time between 01:00 and 05:00 (decisions 14.)
KIZ_SERVER = "kiz-server"
# stored like a scan, but no target of their own: the OS configuration checks (sca.py), the kiz agents' host lines
# (agent_hosts.py)
_SKIP = {"wazuh-sca", "kiz-agent", "kiz-agent-apps", "kiz-agent-os"}   # kiz-core's own sources, said per server below
# a server's apps kiz server could not check (agent_apps.py's appsState)
APPS_NOT_CHECKED = {
    "not_whole": "the kiz agent's newest report of the apps was not whole after 2 hours (the one before it is shown)",
    "unreadable": "kiz server could not read part of the kiz agent's reports of the apps (the last results are shown)",
    "scan_failed": "kiz server's vulnerability scan of the apps failed (tried again every hour; the last results are shown)",
    "not_written": "kiz server could not write the apps' files for the scan (is its disk full?; the last results are shown)"}


def parse_agents(text: str) -> dict[str, str]:
    """`agent_control -l` -> {agent name: state}, without the manager itself (ID 000)."""
    agents = {}
    for line in text.splitlines():
        m = re.match(r"\s*ID: (\d+), Name: (.+?), IP: [^,]*, (.+?)\s*$", line)
        if m and m[1] != "000":
            agents[m[2]] = m[3]
    return agents


def parse_agent_ids(text: str) -> dict[str, str]:
    """`agent_control -l` -> {agent name: its ID}, without the manager itself (ID 000)."""
    return {m[2]: m[1] for m in re.finditer(r"^\s*ID: (\d+), Name: (.+?), IP: ", text, re.M) if m[1] != "000"}


def kiz_agent_reports(root: Path) -> dict[str, dict] | None:
    """wazuh-forward's spool (wazuh.Spool) -> {agent ID: {"name", "last"}}: when kiz server last received a done line
    from the kiz agent (its <ID>/last.json; the days themselves may be large and are not read). None when the spool
    cannot be read."""
    try:
        agents = [d for d in root.iterdir() if re.fullmatch(r"[0-9]{3,8}", d.name) and not d.is_symlink()]
    except OSError:
        return None
    out: dict[str, dict] = {}
    for d in agents:
        f = d / "last.json"
        try:
            if f.is_symlink() or f.stat().st_size > 4096:
                continue
            rec = json.loads(f.read_text(encoding="utf-8", errors="replace"))
            agent, status, skip = rec.get("agent", ""), rec.get("status", ""), rec.get("skip", "")
            out[d.name] = {"name": str(rec["name"]), "last": float(rec["at"]), "agent": agent if isinstance(agent, str) else "",
                           "status": status if isinstance(status, str) else "", "skip": skip if isinstance(skip, str) else ""}
        except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError):
            continue
    return out


def skip_hash(names: list[str]) -> str:
    """How a kiz agent names its list of files to skip (/opt/kiz-agent/skip, one a line): 16 hex of its sha256."""
    return hashlib.sha256("".join(n + "\n" for n in names).encode()).hexdigest()[:16]


def kiz_agent_state(name: str, reports: dict[str, dict], ids: dict[str, str], now: float,
                    skip: list[str] | None = None) -> tuple[str, int]:
    """("ok"|"never"|"stale"|"old", hours since the last report) for a connected agent. By the ID: a server removed
    and registered again under the same name is another agent. "old": a kiz agent from before this version (the
    stub, put there by an earlier line, says it ran and looks for nothing). "skip": it uses another list of files to
    skip than config/kiz.toml's (skip; None: not known, not compared)."""
    rep = reports.get(ids.get(name, ""))
    if rep is None or rep.get("name") != name:
        return "never", 0
    hours = int((now - rep["last"]) // 3600)
    if hours >= KIZ_AGENT_HOURS:
        return "stale", hours
    if rep.get("agent") == "1" and rep.get("skip"):   # looks for secret values, sends no server's line
        return "older", hours
    if rep.get("agent") == "2" and rep.get("skip"):   # its apps' files in a form kiz-core does not scan
        return "nofiles", hours
    if rep.get("agent") == "3" and rep.get("skip"):   # its apps' files, but no OS package list (docs/decisions.md 78.)
        return "noos", hours
    if rep.get("agent") == "4" and rep.get("skip"):   # sends everything, but its setup lacks version 5's settings
        return "settings", hours
    if rep.get("agent") != KIZ_AGENT_VERSION or not rep.get("skip"):   # no list said: an agent before the list
        return "old", hours
    if rep.get("status") in CANNOT_LOOK:
        return "cannot:" + rep["status"], hours
    if skip is not None and rep.get("skip") != skip_hash(skip):
        return "skip", hours
    return "ok", hours


def parse_outdated(text: str) -> dict[str, str] | None:
    """`agent_upgrade -l` -> {agent name: its version} for the agents whose version is not kiz server's
    (Wazuh lists every other version, newer too). None when the text is no such list: agent_upgrade prints
    its errors on stdout and exits 0, so only its last line ("All agents are updated." or "Total outdated
    agents: N") says the list is whole.

    The agents refuse Wazuh's remote upgrade (docs/decisions.md, 64.): each is changed on its server.
    """
    if not re.search(r"^(All agents are updated\.|Total outdated agents: \d+)\s*$", text, re.M):
        return None
    outdated = {}
    for line in text.splitlines():
        m = re.match(r"\s*(\d{3,})\s+(.+?)\s+Wazuh (v\d+(?:\.\d+)*)\s*$", line)
        if m and m[1] != "000":
            outdated[m[2]] = m[3]
    return outdated


# Zabbix hosts that are kiz's own and no server of the user's: Wazuh's alerts arrive on a trapper host
_ZABBIX_INTERNAL = {wazuhmon.HOST}
_ZABBIX_STATE = {"1": "available", "2": "unavailable"}


def zabbix_lines(api) -> str:
    """kiz core zabbix-hosts: "zabbix<TAB><name><TAB>available|unavailable|unknown" per host whose agent sends
    to kiz server (active checks), "zabbix-shared<TAB><name>" per kiz host still on the key every server shared
    (no key of its own: hostkey.py), then an end line: a list cut short is no list (scan-host.sh, scan.sh).
    The shared lines are their own: a kiz from before reads the state lines only."""
    lines, shared = [], []
    for h in api.call("host.get", {"output": ["host", "active_available"], "filter": {"status": 0},
                                   "selectTags": ["tag", "value"]}):
        if h["host"] in _ZABBIX_INTERNAL:
            continue
        name = _name("kiz server") if h["host"] == "Zabbix server" else h["host"]
        lines.append(f"zabbix\t{name}\t{_ZABBIX_STATE.get(str(h.get('active_available')), 'unknown')}")
        tags = {(t.get("tag"), t.get("value")) for t in h.get("tags") or []}
        if (h["host"] != "Zabbix server" and ("managed-by", "kiz") in tags
                and not any(t == hostkey.IDENTITY_TAG for t, _ in tags)):
            shared.append(f"zabbix-shared\t{name}")
    return "\n".join(lines + shared + ["zabbix-hosts: complete"]) + "\n"


def parse_zabbix(text: str) -> dict[str, str] | None:
    """zabbix_lines' text -> {host: state}; None without its end line (not known)."""
    if not re.search(r"^zabbix-hosts: complete\s*$", text, re.M):
        return None
    return {m[1]: m[2] for m in re.finditer(r"^zabbix\t([^\t\n]+)\t(\w+)\s*$", text, re.M)}


def parse_zabbix_shared(text: str) -> set[str] | None:
    """zabbix_lines' text -> the hosts on the key every server shared; None without its end line (not known)."""
    if not re.search(r"^zabbix-hosts: complete\s*$", text, re.M):
        return None
    return {m[1] for m in re.finditer(r"^zabbix-shared\t([^\t\n]+?)\s*$", text, re.M)}


def _agent_fix(name: str) -> str:
    # ./kiz scan kiz-server does not look at the agent (./kiz install prints its line)
    return "./kiz install" if name == KIZ_SERVER else _cmd(name)


def _name(source: str) -> str:
    return KIZ_SERVER if source == "kiz server" else source


def _cmd(*words: str) -> str:
    return " ".join(["./kiz", "scan", *(w if w.startswith("<") or w.startswith("--") else shlex.quote(w)
                                        for w in words)])


def _scanned(collected: str | None, tz) -> datetime.datetime | None:
    try:
        return datetime.datetime.fromisoformat(collected).astimezone(tz) if collected else None
    except ValueError:
        return None


def rows(agents: dict[str, str] | None, results: list[dict], now: datetime.datetime,
         outdated: dict[str, str] | None = None, zabbix: dict[str, str] | None = None,
         zabbix_shared: set[str] | None = None,
         reports: dict[str, dict] | None = None, ids: dict[str, str] | None = None,
         skip: list[str] | None = None) -> list[dict]:
    """One row per target: name, checked (YYYY-MM-DD or None), problems, cmd and fill (for <...> in cmd).

    agents is None when kiz server's Wazuh could not be asked: then nothing is said about agents. reports (the kiz
    agents', by agent ID) and ids (agent name -> ID) are None when not known: then nothing is said about kiz agents.
    """
    out: dict[str, dict] = {}
    apps_state = {_name(str(a.get("name"))): a.get("appsState") for res in results if res.get("source") == "kiz-agent-apps"
                  for a in res.get("assets") or [] if isinstance(a, dict)}
    for res in results:
        source = res.get("source", "")
        if not source or source in _SKIP:
            continue
        is_aws = str(res.get("group", "")).startswith("AWS ")
        name = f"{source} (AWS)" if is_aws else _name(source)
        at = _scanned(res.get("collected"), now.tzinfo)
        info = (res.get("assets") or [{}])[0].get("info", {}) if not is_aws else {}
        # host_findings writes "アプリ" for every server, an empty list when no folder was scanned. A scan
        # replaces only what it read (findings.merge_host / merge_aws): each app and region says when it was read.
        parts = ({r: at_r for r, at_r in (res.get("regions") or {}).items() if re.fullmatch(r"[a-z0-9-]+", str(r))}
                 if is_aws else {str(a.get("dir")): a.get("checked") for a in info.get("アプリ") or []
                                 if isinstance(a, dict) and str(a.get("dir", "")).startswith("/")})
        out[name] = {"name": name, "source": source, "aws": is_aws, "at": at, "apps": bool(info.get("アプリ")),
                     "parts": {p: _scanned(c, now.tzinfo) or at for p, c in parts.items()}}
    for agent in agents or {}:
        out.setdefault(agent, {"name": agent, "source": agent, "aws": False, "at": None, "apps": None, "parts": {}})

    listed = []
    for row in sorted(out.values(), key=lambda r: (r["aws"], r["name"] != KIZ_SERVER, r["name"])):
        name, problems, cmd, fill = row["name"], [], "", None
        # an account: every region it has (./kiz scan --aws <profile> alone reads only the profile's region)
        # a server: its apps too (./kiz scan <host> alone reads only the OS)
        again = _cmd("--aws", row["source"], *sorted(row["parts"])) if row["aws"] else \
            _cmd(name, *covering(sorted(row["parts"])))
        agent_fix = _agent_fix(name)   # ./kiz scan kiz-server also stops without a folder the first time
        with_folder = _cmd(name, "<folder>")
        folder_fill = ("<folder>", f"a folder on {name} that holds your programs (every app under it is found)")
        if not row["aws"] and agents is not None:
            state = agents.get(name)
            if state is None:
                problems.append("no Wazuh agent: no intrusion detection or OS configuration checks")
                cmd = agent_fix
            elif state != "Active":
                problems.append(f"the Wazuh agent {'never connected' if state == 'Never connected' else 'is ' + state.lower()}")
                cmd = agent_fix
            elif name in (outdated or {}):
                problems.append(f"the Wazuh agent's version ({outdated[name]}) is not kiz server's")
                cmd = agent_fix
            elif reports is not None and ids is not None:
                said = kiz_agent_state(name, reports, ids, now.timestamp(), skip)
                if said[0] == "never":
                    problems.append("no report from the kiz agent yet")
                    cmd = agent_fix
                elif said[0] == "stale":
                    problems.append(f"no report from the kiz agent for {said[1]} hours")
                    cmd = agent_fix
                elif said[0] == "old":
                    problems.append("the kiz agent is an older version that does not look for secret values")
                    cmd = agent_fix
                elif said[0] == "older":
                    problems.append("the kiz agent is an older version that does not send whether the server needs "
                                    "a restart, nor its containers")
                    cmd = agent_fix
                elif said[0] == "nofiles":
                    problems.append("the kiz agent is an older version whose apps' lock files kiz server does not check")
                    cmd = agent_fix
                elif said[0] == "noos":
                    problems.append("the kiz agent is an older version that does not send the OS package list")
                    cmd = agent_fix
                elif said[0] == "settings":
                    problems.append("its agents were set up by an older kiz, without this one's security settings")
                    cmd = agent_fix
                elif said[0] == "skip":
                    problems.append("the kiz agent uses an older list of files to skip (config/kiz.toml [secrets] skip)")
                    cmd = agent_fix
                elif said[0].startswith("cannot:"):
                    why, fixed_by_line = CANNOT_LOOK[said[0].split(":", 1)[1]]
                    problems.append(f"the kiz agent could not look for secret values: {why}")
                    if fixed_by_line:
                        cmd = agent_fix
        if not row["aws"] and apps_state.get(name) in APPS_NOT_CHECKED:
            problems.append(APPS_NOT_CHECKED[apps_state[name]])
        if not row["aws"] and zabbix is not None:   # None: kiz server's Zabbix could not be asked
            if name not in zabbix:
                problems.append("no Zabbix agent: no up/down or load monitoring")
                cmd = cmd or agent_fix
            elif zabbix[name] == "unavailable":
                problems.append("the Zabbix agent sends no data")
                cmd = cmd or agent_fix
            elif zabbix[name] == "unknown":   # just set up, or sending to kiz server's old address
                problems.append("the Zabbix agent has sent no data yet (just set up: wait a minute or two)")
                cmd = cmd or agent_fix
            if name in (zabbix_shared or ()):   # another server holding that key could send as this one
                problems.append("the Zabbix agent sends with the key every server shares: another server could "
                                "send as it")
                cmd = cmd or agent_fix
        if row["at"] is None:
            problems.append("never scanned")
            if not cmd:
                cmd, fill = (with_folder, folder_fill) if name == KIZ_SERVER else (again, None)
        elif not row["aws"] and not row["apps"]:
            problems.append("only the OS was checked")
            if not cmd:
                cmd, fill = with_folder, folder_fill
        if row["at"] is not None and (age := (now - row["at"]).days) >= STALE_DAYS:
            problems.append(f"last scanned {age} days ago")
            cmd = cmd or again
        elif stale := {p: (now - at_p).days for p, at_p in row["parts"].items()
                       if at_p is not None and (now - at_p).days >= STALE_DAYS}:
            n, oldest = len(stale), max(stale.values())
            what = ("region" if row["aws"] else "app") + ("s" if n > 1 else "")
            problems.append(f"{n} {what} last checked {oldest} days ago")
            if not cmd:
                cmd = _cmd("--aws", row["source"], *sorted(stale)) if row["aws"] else _cmd(name, *covering(sorted(stale)))
        listed.append({"name": name, "checked": row["at"].strftime("%Y-%m-%d") if row["at"] else None,
                       "problems": problems, "cmd": cmd, "fill": fill})
    return listed


def _paint(color: bool, code: str, text: str) -> str:
    return f"\033[{code}m{text}\033[0m" if color else text


def _command(color: bool, cmd: str) -> str:
    if color:
        cmd = re.sub(r"(<[^>]+>)", "\033[1;33m\\1\033[0;36m", cmd)
    return "      " + _paint(color, "36", cmd)


def render(listed: list[dict], color: bool, agents_known: bool, check: str = "./kiz status",
           versions_known: bool = True, zabbix_known: bool = True, reports_known: bool = True) -> str:
    """check: the command that shows whether kiz server's parts run, said when its Wazuh did not answer."""
    lines = []
    if not listed:
        lines.append("No targets yet. To add a server:" if agents_known else
                     "No scan is stored. To add a server:")
        lines.append(_command(color, "./kiz scan <ssh name>"))
        lines.append("        " + _paint(color, "1;33", "<ssh name>") + ": the name you use with ssh to log in to it")
    else:
        width = max(len("TARGET"), *(len(r["name"]) for r in listed)) + 2
        lines.append(f"{'TARGET':<{width}}SCANNED")
        for r in listed:
            line = f"{r['name']:<{width}}{r['checked'] or 'never':<12}"
            if r["problems"]:
                line += _paint(color, "1;33", "; ".join(r["problems"]))
            lines.append(line.rstrip())
            if r["cmd"]:
                lines.append(_command(color, r["cmd"]))
                if r["fill"]:
                    lines.append("        " + _paint(color, "1;33", r["fill"][0]) + ": " + r["fill"][1])
    if not agents_known:
        lines.append(_paint(color, "1;33", "WARN:") + " the Wazuh agents could not be checked (kiz server's Wazuh"
                     " did not answer). Whether kiz server's parts run:")
        lines.append(_command(color, check))
    unknown = [w for w, known in (("the Wazuh agents' versions", agents_known and versions_known),
                                  ("the Zabbix agents", zabbix_known),
                                  ("the kiz agents' reports", reports_known)) if not known and agents_known]
    if unknown:
        lines.append(_paint(color, "1;33", "WARN:") + f" {' and '.join(unknown)} could not be checked (kiz server did"
                     " not answer). Whether kiz server's parts run:")
        lines.append(_command(color, check))
    return "\n".join(lines) + "\n"


def render_filebeat_missing(color: bool) -> str:
    """kiz's filter is not in the manager's Filebeat settings (compose/wazuh-manager/kiz-filebeat-drop.sh)."""
    return (_paint(color, "1;33", "WARN:") + " kiz's filter is not in the Filebeat settings of kiz server's Wazuh: the"
            " kiz agents' lines reach Wazuh's search database too. They hold no secret values. ./kiz update says"
            " the same; Wazuh's intrusion detection runs as before.\n")


def render_filebeat_unknown(color: bool, check: str) -> str:
    """kiz server's Wazuh could not be asked whether kiz's filter is in its Filebeat settings."""
    return (_paint(color, "1;33", "WARN:") + " kiz's filter in Wazuh's Filebeat settings could not be checked (kiz"
            " server's Wazuh did not answer). Whether kiz server's parts run:\n" + _command(color, check) + "\n")


def covering(dirs: list[str]) -> list[str]:
    """The folders to scan to read these apps again: their deepest common folder when a scan of it reaches every
    one of them (findings.APP_DEPTH), else each app's own folder."""
    from .findings import in_reach
    if len(dirs) <= 1:
        return sorted(dirs)
    common = os.path.commonpath(dirs)
    if common != "/" and all(in_reach(d, common) for d in dirs):
        return [common]
    return sorted(dirs)


def render_outdated(outdated: dict[str, str], color: bool) -> str:
    """./kiz update, at the end: the agents to upgrade on their servers, each with its command."""
    if not outdated:
        return ""
    lines = [_paint(color, "1;33", "WARN:") + " Wazuh agents that do not run kiz server's version (they refuse"
             " Wazuh's remote upgrade). Each says how to change it:"]
    for name in sorted(outdated):
        lines.append(f"  {name} ({outdated[name]})")
        lines.append(_command(color, _agent_fix(name)))
    return "\n".join(lines) + "\n"
