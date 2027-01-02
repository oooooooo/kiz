"""Build the dashboard's JSON from the Zabbix API (read-only token).

state(): problems grouped by kind+trigger, plus a map of every monitored host.
trends(): CPU / memory / filesystem usage per host with a linear forecast.
"""

from __future__ import annotations

import datetime as dt
import re
import shlex
import time
from collections import defaultdict

from .. import findings as findings_store
from ..sources import printable
from ..events import ZABBIX_TO_KIZ
from ..findings.build import NO_RECHECK_BEFORE, NO_RECHECK_YET, DROP_AFTER_FIX_STEP, HISTORY_SAID_BEFORE, history_steps
from ..zabbix.api import ZabbixAPI
from ..zabbix import wazuhmon
from ..zabbix.selfmon import SELF_HOST
from . import runbook

LEVEL_RANK = {"critical": 3, "high": 2, "warning": 1}
LEVEL_LABEL = {"critical": "Critical", "high": "High", "warning": "注意"}
SKIP_GROUPS = {"Discovered hosts"}

TREND_KEYS = {"system.cpu.util": "CPU", "vm.memory.util": "メモリ", "vm.memory.utilization": "メモリ"}
LIMIT = 90.0
MIN_FORECAST_DAYS = 1.0   # less data than this: show the line, but no "rising" / forecast yet


def _level(severity: int) -> str:
    # events.ZABBIX_TO_KIZ is the one table; problems below Warning are not shown, so they count as warning here
    level = ZABBIX_TO_KIZ.get(severity, "warning")
    return "warning" if level == "info" else level


SELF_GROUP = "kiz"   # the map row of kiz server itself


def _group_name(host: dict) -> str:
    names = [g["name"] for g in host.get("hostgroups", []) if g["name"] not in SKIP_GROUPS]
    if host["host"] == SELF_HOST:
        return SELF_GROUP
    return names[0] if names else "その他"


scanned_info: dict[str, dict] = {}
INFO_KEYS = {"system.sw.os": "OS", "system.hostname": "ホスト名", "system.cpu.num": "CPU",
             "vm.memory.size[total]": "メモリ", "system.uptime": "稼働"}


def _zabbix_info(api: ZabbixAPI, hosts: list[dict], heard: dict[str, int] | None = None) -> dict[str, dict]:
    """Facts for Zabbix-monitored hosts: interface IPs + a few agent items. <heard> gets, per host id, when the
    newest of those values arrived (epoch seconds)."""
    info = {h["hostid"]: {"種類": "サーバ（Zabbix で監視）",
                          "IP": sorted({i["ip"] for i in h.get("interfaces", []) if i.get("ip") and i["ip"] != "127.0.0.1"})}
            for h in hosts}
    if not hosts:
        return info
    for it in api.call("item.get", {"hostids": list(info), "output": ["hostid", "key_", "lastvalue", "lastclock"],
                                    "filter": {"key_": list(INFO_KEYS)}}):
        clock = str(it.get("lastclock") or "0")
        if heard is not None and clock.isdigit() and int(clock) > heard.get(it["hostid"], 0):
            heard[it["hostid"]] = int(clock)
        k, v = it["key_"], it.get("lastvalue") or ""
        if not v:
            continue
        if k == "vm.memory.size[total]" and v.isdigit():
            v = f"{int(v) / 1024 ** 3:.1f} GB"
        elif k == "system.sw.os":
            v = v.split(" (")[0].replace("Linux version ", "Linux ")
        elif k == "system.uptime" and v.isdigit():
            v = f"{int(v) // 86400} 日"
        info[it["hostid"]][INFO_KEYS[k]] = v
    return info


# the last three: the new monitoring's (kiz_core/metrics.py), as runbook.KIND_LABEL
FINDING_KIND_LABEL = {"vuln": "脆弱性", "eol": "サポート期限", "reboot": "再起動待ち", "secret": "秘密の値", "config": "設定の不備",   # labels, not passwords  # nosec B105
                      "down": "停止", "disk": "ディスク", "resource": "負荷"}

# ---- software names for search (node>=22, ruby~>3.2, ubuntu<24) ----
SW_ALIASES = {"nodejs": "node", "node.js": "node", "postgresql": "postgres",
              "amazon-rds-mysql": "mysql", "amazon-rds-postgresql": "postgres", "amazon-rds-mariadb": "mariadb",
              "amazon-aurora-mysql": "aurora-mysql", "amazon-aurora-postgresql": "aurora-postgresql",
              "amazon-linux": "amazonlinux", "amazon linux": "amazonlinux"}


def sw_name(name: str) -> str:
    n = name.strip().lower()
    return SW_ALIASES.get(n, n)


def split_sw(product: str, cycle: str) -> list | None:
    """(endoflife.date product, cycle) -> [name, version]; Lambda runtimes like nodejs22.x -> [node, 22]."""
    if product == "aws-lambda":
        m = re.match(r"([a-z]+)(\d[\d.]*)", cycle)
        return [sw_name(m[1]), m[2].rstrip(".")] if m else None
    return [sw_name(product), cycle] if cycle else None


def info_sw(info: dict) -> list[list]:
    """OS / runtime / engine shown in the asset info, as [name, version]."""
    out = []
    m = re.match(r"([A-Za-z][A-Za-z ]*?)\s+(\d[\d.]*)", str(info.get("OS") or ""))
    if m:
        out.append([sw_name(m[1]).replace(" ", ""), m[2]])
    if info.get("ランタイム"):
        s = split_sw("aws-lambda", str(info["ランタイム"]))
        if s:
            out.append(s)
    m = re.match(r"(\S+)\s+(\d[\d.]*)", str(info.get("エンジン") or ""))
    if m:
        out.append([sw_name(m[1]), m[2]])
    return out


def finding_sw(f: dict) -> tuple[list[list], str]:
    """([name, version] ..., app folder or "") for one finding; works for findings saved before "sw" existed."""
    where = f.get("where", "")
    scope = f.get("scope")
    if scope is None:
        scope = where.rsplit("/", 1)[0] if where.startswith("/") else ""
    if f.get("sw"):
        return [[sw_name(n), v] for n, v in f["sw"]], scope
    parts = f.get("key", "").split("|")
    if f.get("kind") == "eol" and len(parts) == 3:
        s = split_sw(parts[1], parts[2])
        return ([s] if s else []), scope
    m = re.search(r"（(\S+) → ", where)
    if f.get("kind") == "vuln" and len(parts) == 3 and m:
        return [[sw_name(parts[2]), m[1]]], scope
    return [], scope


def _add_sw(sw_by_asset: dict, asset: str, items: list[list], scope: str) -> None:
    have = sw_by_asset.setdefault(asset, [])
    for n, v in items:
        if [n, v, scope] not in have:
            have.append([n, v, scope])


def _older(a: str | None, b: str | None) -> str | None:
    """The earlier of two ISO times (either may be missing or unreadable: the other one then)."""
    try:
        return a if a and b and dt.datetime.fromisoformat(a) <= dt.datetime.fromisoformat(b) else (b or a)
    except (TypeError, ValueError):   # from the target: one with a time zone and one without do not compare
        return a or b


BY = ("wazuh", "zabbix", "scan", "kiz_agent", "metrics")   # who found a card (index.html's BY_LABEL)


def _when(collected) -> float:
    """A source's collected (ISO 8601 with its offset, as findings store it) as a time; 0 when there is none."""
    try:
        return dt.datetime.fromisoformat(str(collected)).timestamp()
    except ValueError:
        return 0.0


def _newer_info(old: dict, old_at: str, new: dict, new_at) -> dict:
    """One server's facts from two sources: both kept; a field both give takes the newer source's value (the kiz
    agent's line of today over a scan of last week). An empty list is an answer (no container runs now); an empty
    text is not known, and leaves the older value."""
    if _when(new_at) > _when(old_at):
        return {**old, **{k: v for k, v in new.items() if v not in ("", None)}}
    return {**new, **{k: v for k, v in old.items() if v not in ("", None)}}


def _merge_findings(sources: list[dict], groups: dict, by_asset: dict, host_by_name: dict, now: float,
                    sw_by_asset: dict | None = None, display_of: dict | None = None) -> tuple[list, list]:
    """Add scan findings to the problem groups; return (extra map assets, EoL inventory).
    sw_by_asset gets every known [software, version, app folder] per asset, for search."""
    extra, inventory = [], []
    sw_by_asset = {} if sw_by_asset is None else sw_by_asset
    display_of = display_of or {}
    scanned_info.clear()
    info_at: dict[str, str] = {}   # server -> when the source its facts came from read them
    for src in sources:
        collected = src.get("collected")
        for a in src.get("assets", []):
            a_at = a.get("collected") or collected   # a server's own time (the kiz agent's lines)
            if a["name"] not in host_by_name:
                # one cell per server, also when two sources name it (a scan, the OS configuration checks, the kiz agent)
                known = next((e for e in extra if e["name"] == a["name"]), None)
                if known is None:
                    extra.append({"id": f'f:{a["name"]}', "name": a["name"], "group": a["group"], "info": dict(a.get("info") or {})})
                    if a.get("info"):
                        info_at[a["name"]] = str(a_at or "")
                elif a.get("info"):
                    if not known["info"]:
                        known["group"] = a["group"]
                    known["info"] = _newer_info(known["info"], info_at.get(a["name"], ""), a["info"], a_at)
                    info_at[a["name"]] = max(info_at.get(a["name"], ""), str(a_at or ""), key=_when)
            elif a.get("info"):  # also scanned, and monitored by Zabbix: keep the scan's facts
                scanned_info[a["name"]] = _newer_info(scanned_info.get(a["name"], {}), info_at.get(a["name"], ""),
                                                      a["info"], a_at)
                info_at[a["name"]] = max(info_at.get(a["name"], ""), str(a_at or ""), key=_when)
        for i in src.get("inventory", []):
            s = split_sw(i["product"], i["cycle"])
            scope = i["where"].rsplit("/", 1)[0] if i.get("where", "").startswith("/") else ""
            i = {**i, "sw": s, "scope": scope}
            if s:
                _add_sw(sw_by_asset, i["asset"], [s], scope)
            inventory.append({k: v for k, v in i.items() if k != "card"})   # the card is for findings.merge_*
        for f in src.get("findings", []):
            # a scan replaces only the apps it read: an app kept from an earlier scan says when that was
            read_at = f.get("checked") or collected
            if f["kind"] == "secret" and (f.get("verify") == NO_RECHECK_BEFORE or (
                    f.get("asset") != "kiz server" and "--secrets" in str(f.get("verify")))):
                # kept from a target's earlier --secrets scan, whose command now sends no app files to check,
                # or saved by kiz before #11 with no step
                # with the command that drops only these cards, for that app (./kiz remove ... --secrets)
                name = "kiz-server" if f["asset"] == "kiz server" else f["asset"]   # the command takes kiz-server
                drop = " ".join(["./kiz", "remove", shlex.quote(name), shlex.quote(str(f.get("app") or "/")),
                                 "--secrets"])
                f = {**f, "verify": NO_RECHECK_YET,
                     "steps": list(f.get("steps") or []) + [{"text": DROP_AFTER_FIX_STEP, "cmd": drop}]}
            if f["kind"] == "secret":
                f = _history_steps_now(f)
            f = {**f, "steps": _copyable(f.get("steps") or [])}
            sw, scope = finding_sw(f)
            _add_sw(sw_by_asset, f["asset"], sw, scope)
            aid = host_by_name.get(f["asset"], f'f:{f["asset"]}')
            key = f'{f["kind"]}|{f["key"]}'
            g = groups.get(key)
            if g is None:
                g = groups[key] = {
                    "id": f"g{len(groups) + 1}", "kind": f["kind"], "kindLabel": FINDING_KIND_LABEL.get(f["kind"], "その他"),
                    # which tool found it: one the finding names (the kiz agent's, agent_hosts.py), Wazuh's OS
                    # configuration checks (sca.py), else a scan
                    "by": f["by"] if f.get("by") in BY else "wazuh" if str(f["key"]).startswith("config|sca|") else "scan",
                    "level": f["level"], "title": f["title"], "_desc": f["title"], "cause": f["cause"],
                    "hosts": [], "evidence": list(f.get("evidence", [])), "since": int(now), "acknowledged": False,
                    "next": f["next"], "steps": f["steps"], "verify": f["verify"], "where": f["where"],
                    "wheres": [], "places": [], "_causeMany": f.get("causeMany"), "_steps_all": [], "_verifies": {}, "collected": read_at, "end": f.get("end"), "days": f.get("days"), "key": key,
                }
            if RANK_OF(f["level"]) > RANK_OF(g["level"]):
                g["level"] = f["level"]
            g["collected"] = _older(g["collected"], read_at)   # the card is as old as its oldest reading
            # each way of checking, with its places (a target's secret cannot be checked again; kiz server's can)
            names = g["_verifies"].setdefault(f["verify"], [])
            if display_of.get(aid, f["asset"]) not in names:
                names.append(display_of.get(aid, f["asset"]))
            if aid not in {h["hostid"] for h in g["hosts"]}:   # named as its cell is (a Zabbix host: its display name)
                g["hosts"].append({"hostid": aid, "name": display_of.get(aid, f["asset"])})
            # a place is a server's app: `where` names no server, so the same path on two servers is two places.
            # wheres and the steps grow with places: the page pairs places[i] with wheres[i]
            place = next((p for p in g["places"] if p["asset"] == f["asset"] and p["_where"] == f["where"]), None)
            if place is None:
                g["places"].append({"asset": f["asset"], "scope": scope, "sw": sw, "cvss": f.get("cvss"),
                                    "level": f["level"], "_where": f["where"]})
                g["wheres"].append(f["where"])
                g["_steps_all"].append(f["steps"])
                g["_nextMany"] = f.get("nextMany")
            elif RANK_OF(f["level"]) > RANK_OF(place["level"]):
                place["level"] = f["level"]
            by_asset[aid].append((RANK_OF(f["level"]), f["kind"], f["title"], g["id"]))
    return extra, inventory


# the first git history step as kiz 2b30222 (PR #81) saved it: a line from the app's folder that named no
# repository, so the same file name in two repositories was one line
HISTORY_CHECK_BEFORE = "開発環境で、このアプリのリポジトリの clone の、このアプリのフォルダに移り"


def _history_steps_now(f: dict) -> dict:
    """A secret card saved by an earlier kiz gets today's git history steps. Before PR #81 a step said the value was in
    the history, which kiz never checked: it becomes the steps that look and remove it. PR #81's check named no
    repository: it becomes today's line. A target's card is never scanned again, so it would stay as it was saved.
    A saved card knows no repository: the line is from the app's folder, named by the folder and the server."""
    steps = list(f.get("steps") or [])
    said = next((i for i, s in enumerate(steps) if s.get("text") == HISTORY_SAID_BEFORE), None)
    looked = next((i for i, s in enumerate(steps) if str(s.get("text") or "").startswith(HISTORY_CHECK_BEFORE)), None)
    if said is None and looked is None:
        return f
    # where: "<app folder>/<file from the app folder>:<line>"
    base, where = str(f.get("app") or ""), str(f.get("where") or "")
    rel = where[len(base) + 1:].rpartition(":")[0] if base and where.startswith(base + "/") else ""
    # without the file, the same steps with no command for it: the unchecked words go all the same
    now = history_steps(rel, base, str(f.get("asset") or ""))
    if said is not None:
        return {**f, "steps": steps[:said] + now + steps[said + 1:]}
    return {**f, "steps": steps[:looked] + now[:1] + steps[looked + 1:]}


NO_COMMAND = "（名前に制御文字があるため、コピーするコマンドを出していない場所があります）"


def _copyable(steps: list[dict]) -> list[dict]:
    """The steps without the commands that hold a control character (a folder's name, which a server's users choose):
    pasted, it would run as another command. "unsafe" stays on the step until _say_unsafe."""
    return [s if printable(str(s.get("cmd") or "")) else {**s, "cmd": "", "unsafe": True} for s in steps]


def _say_unsafe(steps: list[dict]) -> list[dict]:
    return [{k: v for k, v in s.items() if k != "unsafe"} | ({"text": s["text"] + NO_COMMAND} if s.get("unsafe") else {})
            for s in steps]


def _merge_steps(all_steps: list[list[dict]]) -> list[dict]:
    """The steps of many places as one list, with every distinct command of a step (one per line). A place shares the
    list of another whose steps hold all of its own, in the same order; each other way follows whole (interleaved, one
    way's fix came after the other's deploy). Steps an earlier kiz saved (no source) are left out when today's hold all
    their commands; else they stay: a place's own command (./kiz remove …) is nowhere else."""
    todays = {s["cmd"] for steps in all_steps if any(s.get("source") for s in steps) for s in steps}
    if todays:
        all_steps = [x for x in all_steps if any(s.get("source") for s in x) or not {s["cmd"] for s in x} - {""} <= todays
                     or not any(s["cmd"] for s in x)]
    ways: list[tuple[str, ...]] = []
    for way in sorted({_words(steps) for steps in all_steps}, key=lambda w: (-len(w), w)):
        if not any(_in_order(way, longer) for longer in ways):
            ways.append(way)
    merged: dict[tuple[str, ...], list[list[dict]]] = {}   # a way -> each of its steps, as the places have it
    for steps in all_steps:
        words = _words(steps)
        way = next(w for w in ways if _in_order(words, w))
        slots = merged.setdefault(way, [[] for _ in way])
        at = -1
        for step, said in zip(steps, words):
            at = way.index(said, at + 1)
            slots[at].append(step)
    return [_one_step(said, same) for way, slots in merged.items() for said, same in zip(way, slots)]


def _words(steps: list[dict]) -> tuple[str, ...]:
    """What tells a step from another: its words, without what differs between places (a version)."""
    return tuple(s.get("textMany") or s["text"] for s in steps)


def _in_order(some: tuple[str, ...], way: tuple[str, ...]) -> bool:
    rest = iter(way)
    return all(said in rest for said in some)


def _one_step(said: str, same: list[dict]) -> dict:
    cmds = list(dict.fromkeys(s["cmd"] for s in same if s["cmd"]))
    text = same[0]["text"] if len({s["text"] for s in same}) == 1 else said   # no one place's version stands for all
    return {**{k: v for k, v in same[0].items() if k != "textMany"}, "text": text, "cmd": "\n".join(cmds), "lines": len(cmds),
            **({"unsafe": True} if any(s.get("unsafe") for s in same) else {})}


def _disk_of(description: str) -> str:
    """'Linux: FS [/var]: Space is low ...' -> 'Linux: FS [/var]': space and inode problems of one disk."""
    m = re.match(r"(.*?FS \[.+\]): ", description)   # greedy: a disk name may itself contain "]"
    return m.group(1) if m else description


# Zabbix's active_available: 1 data arrives, 2 it stopped, 0 not known yet (just registered)
ZABBIX_STATE = {"1": "available", "2": "stopped"}


def RANK_OF(level: str) -> int:  # noqa: N802
    return LEVEL_RANK.get(level, 0)


def packages(sources: list[dict] | None = None) -> dict:
    """The OS packages of each scanned server ({asset: [[name, version], ...]}), for search only.
    Apart from state(): thousands per server, while the page reloads the state every 30 seconds."""
    hosts: dict[str, list] = {}
    for src in (findings_store.load_all() if sources is None else sources):
        for a in src.get("assets") or []:
            pk = a.get("packages")
            if not isinstance(pk, list) or not isinstance(a.get("name"), str):
                continue
            rows = {(sw_name(x[0]), x[1]) for x in pk
                    if isinstance(x, list) and len(x) == 2 and isinstance(x[0], str) and isinstance(x[1], str)}
            hosts[a["name"]] = sorted(list(x) for x in rows | {tuple(r) for r in hosts.get(a["name"], [])})
    return {"generated": int(time.time()), "hosts": hosts}


def _newest_of_each(values: list[str], most: int = 6) -> list[str]:
    """At most this many different alerts, newest first as given: the newest of each server ("L<level> <server> rule
    ...", wazuh.parse) before any second one, so that a server that sends many does not push another's out."""
    alerts = list(dict.fromkeys(values))
    first: dict[str, str] = {}
    for a in alerts:
        first.setdefault((a.split(" ") + [""])[1], a)
    shown = list(dict.fromkeys([*first.values(), *alerts]))[:most]
    return [a for a in alerts if a in shown]


def _alerts_of(api: ZabbixAPI, hostid: str, lo: int, hi: int | None) -> list[str]:
    """The newest different alerts of these levels, in the time the triggers look back. Not the item's last value: one
    item holds the alerts of every level, so the last one is often another card's."""
    items = api.call("item.get", {"hostids": [hostid], "output": ["itemid"], "filter": {"key_": ["wazuh.alert"]}})
    if not items:
        return []
    rows = api.call("history.get", {
        "itemids": [i["itemid"] for i in items], "history": 4, "output": ["clock", "value"],   # 4: text
        "time_from": int(time.time()) - runbook.window_seconds(),
        # the text starts with its level (wazuh.parse); Wazuh's highest is 16
        "search": {"value": [f"L{n} " for n in range(lo, (hi or 16) + 1)]}, "searchByAny": True, "startSearch": True,
        "sortfield": "clock", "sortorder": "DESC", "limit": 5000})   # one attack alone can fill hundreds
    return _newest_of_each([r["value"] for r in rows])


def state(api: ZabbixAPI, sources: list[dict] | None = None) -> dict:
    hosts = api.call("host.get", {"output": ["hostid", "host", "name", "active_available"], "filter": {"status": 0},
                                  "selectInterfaces": ["ip"],
                                  "selectHostGroups": ["name"]})
    problems = api.call("problem.get", {"output": ["eventid", "objectid", "clock", "severity", "name",
                                                   "acknowledged", "opdata"],
                                        "severities": [2, 3, 4, 5], "suppressed": False,
                                        "sortfield": ["eventid"], "sortorder": "DESC"})
    triggers = {}
    if problems:
        # monitored: only triggers still watched (enabled trigger, item and host). Zabbix keeps a problem
        # open after its item is disabled, e.g. a disk that discovery now leaves out, until the item is
        # deleted days later; such a problem is not one the user can act on.
        rows = api.call("trigger.get", {
            "triggerids": sorted({p["objectid"] for p in problems}), "monitored": True,
            "output": ["triggerid", "description", "comments", "priority"],
            "selectHosts": ["hostid", "host", "name"], "selectTags": ["tag", "value"],
            "selectItems": ["name", "lastvalue", "units"], "expandComment": True,
        })
        triggers = {t["triggerid"]: t for t in rows}

    # A disk's problems on one server (space, inodes) become one card; servers whose disk has the same
    # set of problems share it, and a server with a different set gets its own (its level stays its own).
    disk_problems: dict[tuple[str, str], set[str]] = defaultdict(set)
    for p in problems:
        t = triggers.get(p["objectid"])
        if t and t["hosts"] and runbook.classify(t["description"], t.get("tags", [])) == "disk":
            disk_problems[(t["hosts"][0]["hostid"], _disk_of(t["description"]))].add(t["description"])

    by_host: dict[str, list] = defaultdict(list)
    groups: dict[str, dict] = {}
    now = time.time()
    for p in problems:
        t = triggers.get(p["objectid"])
        if not t:
            continue
        host = t["hosts"][0] if t["hosts"] else {"hostid": "", "host": "", "name": "?"}
        kind = runbook.classify(t["description"], t.get("tags", []))
        level = _level(int(p["severity"]))
        same_disk = disk_problems.get((host["hostid"], _disk_of(t["description"])))
        key = f'{kind}|{"|".join(sorted(same_disk)) if kind == "disk" and same_disk else t["description"]}'
        g = groups.get(key)
        if g is None:
            g = groups[key] = {
                "id": f"g{len(groups) + 1}", "kind": kind, "kindLabel": runbook.KIND_LABEL[kind],
                "key": key,   # the same over reloads (the ids are numbered again): the ledger opens a card by it
                # Wazuh's alerts reach Zabbix tagged source=wazuh (wazuhmon.TAGS); scope=security alone is
                # also on Zabbix's own Linux template triggers
                "by": "wazuh" if {"tag": "source", "value": "wazuh"} in [
                    {"tag": x.get("tag"), "value": x.get("value")} for x in t.get("tags", [])] else "zabbix",
                "level": level, "title": p["name"], "_desc": t["description"],
                "cause": (t.get("comments") or "").strip(), "hosts": [], "evidence": [],
                "since": int(p["clock"]), "acknowledged": True, "_names": {}, "_descs": [],
                "_self": host["host"] == SELF_HOST,
                # the place as the ledger names it; the commands log in by the host name (the ssh name)
                # (not kiz server's own: "Zabbix server" is Zabbix's built-in name, no ssh name)
                **runbook.guidance(kind, t["description"], host["name"], host["host"] == SELF_HOST,
                                   "" if host["host"] == SELF_HOST else host["host"], since=int(p["clock"])),
            }
        if t["description"] not in g["_descs"]:
            g["_descs"].append(t["description"])
            cause = (t.get("comments") or "").strip()
            if cause and cause not in g["cause"]:     # a merged card keeps every problem's cause
                g["cause"] = f'{g["cause"]}\n{cause}'.strip()
        g["_names"].setdefault(p["name"], LEVEL_RANK[level])
        if LEVEL_RANK[level] > LEVEL_RANK[g["level"]]:
            g["level"] = level
        g["since"] = min(g["since"], int(p["clock"]))
        g["acknowledged"] = g["acknowledged"] and p["acknowledged"] == "1"
        if host["hostid"] not in {h["hostid"] for h in g["hosts"]}:
            g["hosts"].append({"hostid": host["hostid"], "name": host["name"]})
        if t["description"] in (wazuhmon.LIMIT, wazuhmon.LOST):
            # a problem per value, named by it: the item's last value is only the last one. One line per server (a
            # server may be said many times a day)
            server = re.sub(r"^KIZ: the kiz agent of ([^:]*):.*", r"\1", p["name"])
            seen = g.setdefault("_servers", [])
            if server not in seen:
                seen.append(server)
                if len(g["evidence"]) < 12:
                    g["evidence"].append(p["name"])
                else:
                    g["_more"] = g.get("_more", 0) + 1
        elif t["description"] == wazuhmon.FORWARD:
            # the trigger watches the heartbeat; why it stopped is the forwarder's last reason (wazuh.Heartbeat)
            got = {i.get("key_"): i for i in api.call("item.get", {
                "hostids": [host["hostid"]], "output": ["key_", "lastvalue", "lastclock"],
                "filter": {"key_": ["kiz.forward.error", "kiz.forward.alive"]}})}

            def clock(k):
                c = str((got.get(k) or {}).get("lastclock") or "")
                return int(c) if c.isdigit() else 0
            # only a reason said after the last heartbeat is why it stopped now
            why = [got["kiz.forward.error"]] if got.get("kiz.forward.error", {}).get("lastvalue") and \
                clock("kiz.forward.error") >= clock("kiz.forward.alive") else []
            at = str(why[0].get("lastclock") or "") if why else ""
            when = dt.datetime.fromtimestamp(int(at)).strftime("%m-%d %H:%M") if at.isdigit() else "時刻不明"
            g["evidence"] = [f'最後の理由（{when}）: {why[0]["lastvalue"]}'] if why else \
                ["理由は届いていません（kiz server の部品が止まっているかもしれません）"]
            # as it came, for i18n.localize: the viewer's language and kiz server's time zone
            g["reason"] = {"text": why[0]["lastvalue"], "at": int(at) if at.isdigit() else 0} if why else None
        elif levels := wazuhmon.band(t["description"]):
            g["evidence"] = _alerts_of(api, host["hostid"], *levels)
        elif len(g["evidence"]) < 6:
            vals = ", ".join(f'{i["name"]} = {i["lastvalue"]}{(" " + i["units"]) if i.get("units") else ""}'
                             for i in t.get("items", [])[:2])
            g["evidence"].append(f'{host["name"]}: {p["opdata"] or vals}'.strip())
        by_host[host["hostid"]].append((LEVEL_RANK[level], kind, p["name"], g["id"]))

    # One server, one identity: a scan names a server by its ssh name, which is its Zabbix host name; its display
    # name counts only when it is no other server's host name (else two servers would share a scan)
    technical = {h["host"] for h in hosts}
    host_by_name = {h["name"]: h["hostid"] for h in hosts if h["name"] not in technical} | \
                   {h["host"]: h["hostid"] for h in hosts}
    display_of = {h["hostid"]: h["name"] for h in hosts}
    sw_by_asset: dict[str, list] = {}
    sources = findings_store.load_all() if sources is None else sources
    extra, inventory = _merge_findings(sources, groups, by_host, host_by_name, now, sw_by_asset, display_of)
    scanned = {a.get("name") for src in sources for a in src.get("assets") or []} | set(sw_by_asset)

    def scan_name(h: dict) -> str:
        """The name the scans and the commands to copy use for a Zabbix host: kiz server's own, its host name
        (the agent's Hostname: the ssh name), or a display name it was scanned by that no host has."""
        if h["host"] == SELF_HOST:
            return "kiz server"
        if h["host"] not in scanned and h["name"] not in technical and h["name"] in scanned:
            return h["name"]
        return h["host"]

    for g in groups.values():   # its link to Wazuh's alerts starts from the earliest problem of the card
        if g["kind"] == "security" and g.get("_desc"):
            g["steps"] = runbook.guidance("security", g["_desc"], g["where"], g["_self"], since=g["since"])["steps"]
    out_groups = sorted(groups.values(), key=lambda g: (-LEVEL_RANK[g["level"]], -len(g["hosts"]), g["since"]))
    for g in out_groups:
        g["levelLabel"] = LEVEL_LABEL[g["level"]]
        g["count"] = len(g["hosts"])
        g["ageMinutes"] = int((now - g["since"]) / 60)
        desc = g.pop("_desc")
        g.pop("_servers", None)
        if g.get("_more"):
            g["evidence"].append(f'ほか {g.pop("_more")} 台')
        names, descs, self_host = g.pop("_names", {}), g.pop("_descs", []), g.pop("_self", False)
        # one path on two servers would read as the same line twice under 対象: those lines say their server
        same = {w for w in g.get("wheres", []) if g["wheres"].count(w) > 1}
        if same:
            g["wheres"] = [f'{p["asset"]}: {w}' if w in same else w for p, w in zip(g["places"], g["wheres"])]
        for p in g.get("places", []):
            p.pop("_where", None)
        many_cause, steps_all = g.pop("_causeMany", None), g.pop("_steps_all", None)
        verifies = g.pop("_verifies", None) or {}
        if len(verifies) > 1:   # one card, one row per way of checking: the first one's text was the card's for all
            g["verify"] = "\n".join(f'{"、".join(names)}：{v}' for v, names in verifies.items())
        next_many = g.pop("_nextMany", None)
        if g.get("wheres"):
            g["count"] = len(g["wheres"])        # places (apps / functions), not just servers
        if g.get("wheres") and g["count"] > 1:   # scan findings: list where, keep the title
            if next_many:
                g["next"] = next_many
            g["where"] = f'{g["count"]} か所'
            if many_cause:
                g["cause"] = many_cause.format(n=g["count"])
            g["steps"] = _merge_steps(steps_all)
            g["evidence"] = g["evidence"] + ["", "対象:"] + g["wheres"][:12] + \
                ([f"…ほか {g['count'] - 12} か所"] if g["count"] > 12 else [])
        elif g["count"] > 1:  # one title for many hosts: the trigger text without per-host values
            g["title"] = re.sub(r"\s*\([^)]*\{[^}]*\}[^)]*\)|\{[^}]*\}", "", desc).strip(" :")
        if len(descs) > 1:     # one disk, several problems (space and inodes): one card, Zabbix's words kept
            texts = list(names) if g["count"] == 1 else \
                [re.sub(r"\s*\([^)]*\{[^}]*\}[^)]*\)|\{[^}]*\}", "", d).strip(" :") for d in descs]
            texts = sorted(dict.fromkeys(texts), key=lambda n: -names.get(n, 0))
            disk = _disk_of(texts[0])
            g["title"] = texts[0] + "".join(" / " + n.removeprefix(disk).lstrip(": ") for n in texts[1:])
            g.update({k: v for k, v in runbook.guidance(g["kind"], " ".join(descs), g["where"], self_host).items()
                      if k != "where"})

    for g in out_groups:
        g["steps"] = _say_unsafe(g["steps"] if "wheres" in g else _copyable(g["steps"]))   # a scan's: done place by place
    heard: dict[str, int] = {}
    zinfo = _zabbix_info(api, hosts, heard)
    map_groups: dict[str, list] = defaultdict(list)
    for h in sorted(hosts, key=lambda h: h["name"]):
        issues = sorted(by_host.get(h["hostid"], []), reverse=True)
        worst = issues[0] if issues else None
        scan = scanned_info.get(h["host"]) or (scanned_info.get(h["name"]) if h["name"] not in technical else None)
        map_groups[_group_name(h)].append({
            "name": h["name"], "info": {**zinfo.get(h["hostid"], {}), **(scan or {})}, "zabbixId": h["hostid"],
            "_zabbix": ZABBIX_STATE.get(str(h.get("active_available")), "pending"), "_zabbix_at": heard.get(h["hostid"]),
            "scan": scan_name(h),
            "level": {3: "critical", 2: "high", 1: "warning"}[worst[0]] if worst else "ok",
            "kind": worst[1] if worst else "",
            "groups": sorted({i[3] for i in issues}),
            "issues": [i[2] for i in issues][:5],
        })
    for a in extra:
        issues = sorted(by_host.get(a["id"], []), reverse=True)
        worst = issues[0] if issues else None
        map_groups[a["group"]].append({
            "name": a["name"], "scan": a["name"],
            "level": {3: "critical", 2: "high", 1: "warning"}[worst[0]] if worst else "ok",
            "kind": worst[1] if worst else "", "groups": sorted({i[3] for i in issues}),
            "issues": [i[2] for i in issues][:5], "info": a.get("info", {}),
        })
    # what kiz server receives from each scanned server: the scan's word for Wazuh, Zabbix's own word for Zabbix
    # (each cell from its own Zabbix host; a server only scanned is not on Zabbix)
    for cells in map_groups.values():
        for c in cells:
            zabbix, at = c.pop("_zabbix", "none"), c.pop("_zabbix_at", None)
            mon = (c.get("info") or {}).get("監視")
            if isinstance(mon, dict):
                c["info"] = {**c["info"], "監視": {**mon, "zabbix": zabbix, **({"zabbixAt": at} if at else {})}}
    for cells in map_groups.values():   # software list per cell, for search
        for c in cells:
            sw = list(sw_by_asset.get(c.get("scan", c["name"]), []))
            # also what an earlier scan by its display name found, when that name is no other host's host name
            if c["name"] != c.get("scan", c["name"]) and c["name"] not in technical:
                sw += [x for x in sw_by_asset.get(c["name"], []) if x not in sw]
            for n, v in info_sw(c.get("info") or {}):
                if not any(x[0] == n and x[2] == "" for x in sw):
                    sw.append([n, v, ""])
            c["sw"] = sw
    levels = defaultdict(int)
    for cells in map_groups.values():
        for c in cells:
            levels[c["level"]] += 1
    return {
        "generated": int(now),
        "total": len(hosts) + len(extra),
        "levels": {k: levels.get(k, 0) for k in ("critical", "high", "warning", "ok")},
        "groups": out_groups,
        "map": [{"name": k, "hosts": v} for k, v in sorted(map_groups.items(), key=lambda kv: (kv[0] != SELF_GROUP, kv[0]))],
        "eol": sorted(inventory, key=lambda i: (i["days"] is None, i["days"] if i["days"] is not None else 0)),
    }


def _fit(points: list[tuple[float, float]]) -> tuple[float, float]:
    """Least squares: returns (slope per day, last value)."""
    n = len(points)
    if n < 2:
        return 0.0, points[-1][1] if points else 0.0
    xs = [p[0] / 86400 for p in points]
    ys = [p[1] for p in points]
    mx, my = sum(xs) / n, sum(ys) / n
    den = sum((x - mx) ** 2 for x in xs) or 1.0
    slope = sum((x - mx) * (y - my) for x, y in zip(xs, ys)) / den
    return slope, ys[-1]


def _buckets(rows: list[tuple[int, float]], start: int, end: int, n: int = 48) -> list[tuple[float, float]]:
    size = max(1, (end - start) // n)
    acc: dict[int, list[float]] = defaultdict(list)
    for clock, value in rows:
        acc[(clock - start) // size].append(value)
    return [(start + b * size + size / 2, sum(v) / len(v)) for b, v in sorted(acc.items())]


def trends(api: ZabbixAPI, days: int, sources: list[dict] | None = None) -> dict:
    end = int(time.time())
    start = end - days * 86400
    zhosts = api.call("host.get", {"output": ["hostid", "host", "name"], "filter": {"status": 0}})
    hosts = {h["hostid"]: h["name"] for h in zhosts}
    items = api.call("item.get", {"hostids": list(hosts), "output": ["itemid", "hostid", "key_"],
                                  "filter": {"status": 0}, "startSearch": True, "searchByAny": True,
                                  "search": {"key_": [*TREND_KEYS, "vfs.fs.dependent.size["]}})
    wanted = []
    for it in items:
        k = it["key_"]
        if k in TREND_KEYS:
            wanted.append((it, TREND_KEYS[k]))
        elif k.startswith("vfs.fs.dependent.size[") and k.endswith(",pused]"):
            fs = k[len("vfs.fs.dependent.size["):-len(",pused]")]
            wanted.append((it, f"ディスク {fs.replace('/hostfs', '') or '/'}"))
    ids = [w[0]["itemid"] for w in wanted]
    series: dict[str, list] = defaultdict(list)
    for i in range(0, len(ids), 200):
        for r in api.call("trend.get", {"itemids": ids[i:i + 200], "time_from": start, "time_till": end,
                                        "output": ["itemid", "clock", "value_avg"]}):
            series[r["itemid"]].append((int(r["clock"]), float(r["value_avg"])))
    # Fresh installs have no hourly trends yet: fall back to raw history for the missing items.
    missing = [i for i in ids if len(series.get(i, [])) < 3]
    for i in range(0, len(missing), 50):
        for r in api.call("history.get", {"itemids": missing[i:i + 50], "history": 0, "time_from": max(start, end - 2 * 86400),
                                          "output": ["itemid", "clock", "value"], "sortfield": "clock", "limit": 20000}):
            series[r["itemid"]].append((int(r["clock"]), float(r["value"])))

    charts, drawn = [], {}   # drawn: (hostid, metric) Zabbix has a chart for -> the time of its newest value
    for it, label in wanted:
        rows = sorted(series.get(it["itemid"], []))
        # A new install has less data than the range: spread the buckets over what exists.
        pts = _buckets(rows, max(start, rows[0][0]) if rows else start, end)
        if len(pts) < 2:
            continue
        slope, now_v = _fit(pts)
        span_days = max((pts[-1][0] - pts[0][0]) / 86400, 1 / 24)
        delta = slope * span_days
        enough = span_days >= MIN_FORECAST_DAYS
        rising = enough and delta >= 3 and slope > 0
        days_left = (LIMIT - now_v) / slope if enough and slope > 0 and now_v < LIMIT else None
        charts.append({
            "host": hosts.get(it["hostid"], "?"), "metric": label, "unit": "%", "now": round(now_v, 1),
            "delta": round(delta, 1) if enough else 0.0, "rising": rising, "limit": LIMIT, "learning": not enough,
            "daysToLimit": round(days_left) if days_left is not None and days_left < 3650 else None,
            "points": [[int(x), round(y, 2)] for x, y in pts],
        })
        key = (it["hostid"], label)
        drawn[key] = max(drawn.get(key, 0), rows[-1][0])   # rows, not pts: a bucket's time is its middle
    # Series stored by scans (e.g. AWS cost per account), shown alongside the Zabbix ones. A server whose agent
    # sends to Zabbix keeps only Zabbix's graphs: one point per scan says the same thing with less detail.
    # Per metric: a metric Zabbix does not graph for that server keeps its scan line. A display name that is
    # another server's host name does not match (the same rule as state()).
    technical = {h.get("host") for h in zhosts}
    # (a metric with too few points for a chart keeps its scan line: it would have no graph at all)
    # A Zabbix graph that ends more than a day before the scan (a stopped agent; its old week still draws) would
    # show an old value as the current one: the scan line stays. Within a day: trends lag an hour or two.
    by_zabbix: dict[tuple, int] = {}
    for h in zhosts:
        for (hid, label), last in drawn.items():
            if hid != h["hostid"]:
                continue
            for n in (h.get("host"), h.get("name") if h.get("name") not in technical else None):
                if n:
                    by_zabbix[(n, label)] = max(by_zabbix.get((n, label), 0), last)
    for src in (findings_store.load_all() if sources is None else sources):
        for t in src.get("trends", []):
            metric = str(t.get("metric", "")).removesuffix("（検査時点）")
            zabbix_last = by_zabbix.get((t.get("host"), metric))
            scan_last = t["points"][-1][0] if t.get("points") else 0
            if t.get("unit") == "%" and zabbix_last is not None and zabbix_last >= scan_last - 86400:
                continue
            pts = [p for p in t["points"] if p[0] >= start]
            if len(pts) >= 2 or (pts and t.get("learning")):
                charts.append({"limit": None, "daysToLimit": None, "learning": False, "delta": None,
                               **t, "points": pts})
    charts.sort(key=lambda c: (not c["rising"], c["daysToLimit"] if c["daysToLimit"] is not None else 10**6,
                               c.get("unit") == "USD", -c["now"]))
    return {"generated": end, "days": days, "charts": charts}
