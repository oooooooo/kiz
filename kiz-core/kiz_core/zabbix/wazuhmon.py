"""Zabbix side of the Wazuh alert forwarding (see kiz_core/wazuh.py).

Template "KIZ Wazuh alert checks": trapper items that only the `wazuh-forward` container may send to.
- Wazuh's alerts: three triggers by Wazuh rule level, tagged scope=security so the dashboard shows them as 侵入の疑い.
  A problem clears itself 30 minutes after the last alert of its level; the newest alerts of its level are the evidence.
- kiz's own (scope=kiz, never 侵入の疑い): a server whose kiz agent sent more than kiz keeps a day (Critical,
  docs/decisions.md 19.; a problem per server, named by the value), and wazuh-forward not keeping or sending Wazuh's
  alerts (High: its heartbeat stopped, wazuh.Heartbeat).
Host "KIZ Wazuh alerts" uses it.
"""

from __future__ import annotations

from .api import ZabbixAPI, ZabbixError
from .selfmon import MARK, _ensure_template_group

TEMPLATE = "KIZ Wazuh alert checks"
HOST = "KIZ Wazuh alerts"                # kiz_core.wazuh.HOST sends here
HOST_GROUP = "KIZ/Security"
SENDER = "wazuh-forward"                 # compose service name; Zabbix accepts trapper values only from it
WINDOW = "30m"
TAGS = [{"tag": "scope", "value": "security"}, {"tag": "source", "value": "wazuh"}]

KIZ_TAGS = [{"tag": "scope", "value": "kiz"}, {"tag": "source", "value": "kiz"}]

ITEMS = [
    {"key_": "wazuh.alert.level", "name": "Wazuh: alert level", "value_type": 3, "tags": TAGS},
    {"key_": "wazuh.alert", "name": "Wazuh: alert", "value_type": 4, "tags": TAGS},
    {"key_": "kiz.agent.limit", "name": "kiz agent: over the day's limit", "value_type": 4, "tags": KIZ_TAGS},
    {"key_": "kiz.agent.lost", "name": "kiz agent: lines kiz server could not keep", "value_type": 4, "tags": KIZ_TAGS},
    {"key_": "kiz.forward.alive", "name": "kiz: Wazuh alerts forwarded and kept", "value_type": 3, "tags": KIZ_TAGS},
    {"key_": "kiz.forward.error", "name": "kiz: why Wazuh alerts were not kept", "value_type": 4, "tags": KIZ_TAGS},
]

# kiz's own problems: (description, priority, expression, extra fields). Descriptions are what runbook.guidance
# picks the steps by.
LIMIT = "KIZ: a server's kiz agent sent more than kiz keeps"
FORWARD = "KIZ: Wazuh's alerts are not all forwarded and kept"
LOST = "KIZ: kiz server could not keep a server's kiz agent lines"
KIZ_TRIGGERS = [
    # the last value only: a period (count(...,1d)) is computed again only on a new value and would never clear; the
    # forwarder sends "OK" when kiz server's day changes (wazuh.Spool)
    (LIMIT, 5, f'last(/{TEMPLATE}/kiz.agent.limit)<>"OK"',
     {"type": 1, "event_name": "{ITEM.VALUE1}",   # a problem for each server said (wazuh.Spool says each once a day)
      "comments": "対象サーバの kiz agent が、kiz server が 1 日に残す量（1 行 32 KB、5,000 行、「終わった」の行 48 行）を"
                  "超えて送りました。超えた分は残していません。対象サーバが乗っ取られて大量に送っているか、kiz agent の"
                  "不具合です。kiz server の日付（UTC）が変わると（日本時間の 9 時）自動で消えます。"}),
    (LOST, 5, f'last(/{TEMPLATE}/kiz.agent.lost)<>"OK"',
     {"type": 1, "event_name": "{ITEM.VALUE1}",
      "comments": "kiz server が、台の kiz agent の行を 1 時間（または全部の台で 64 MB）書けず、残すのをやめました。"
                  "その間の行は残っていません。kiz server のディスクの空きか、保存先の権限の問題です。"
                  "kiz server の日付（UTC）が変わると（日本時間の 9 時）自動で消えます。"}),
    (FORWARD, 4, f"nodata(/{TEMPLATE}/kiz.forward.alive,30m)=1",
     {"comments": "kiz server が 30 分、Wazuh のアラートを Zabbix に送れていないか、アラートを読んだ位置・OS の設定の検査・"
                  "kiz agent の行を保存できていません。または、Zabbix が断ったアラートを、kiz server が送るのをやめました。"
                  "侵入の疑いがダッシュボードに出ないことがあります。根拠は最後の理由です。"}),
]

# (description, Zabbix priority, lowest level, highest level or None). Zabbix 5 = critical, 4 = high, 2 = warning.
BANDS = [
    ("Wazuh: critical alert (level 12+)", 5, 12, None),
    ("Wazuh: high alert (level 10-11)", 4, 10, 11),
    ("Wazuh: alert (level 7-9)", 2, 7, 9),
]


def band(description: str) -> tuple[int, int | None] | None:
    """The (lowest, highest or None) level of a BANDS trigger; None for any other trigger."""
    return next(((lo, hi) for desc, _, lo, hi in BANDS if desc == description), None)


COMMENT = ("Wazuh が {range} の警告を出しました（直近 {window}）。根拠は、このレベルの新しい警告の要約です（同じ内容は 1 行、6 行まで）。"
           "どのサーバ（agent）で、どのルールか、どこから（from）かを確かめます。同じ時間のアラートは、手順の URL で一覧で見られます。"
           "最後の警告から {window} たつと自動で消えます。消えたのは新しい警告が来なくなったからで、直ったとは限りません。")


def expression(lo: int, hi: int | None) -> str:
    # text item first; no opdata (Zabbix shortens text there), the dashboard reads the items' history
    level = f"/{TEMPLATE}/wazuh.alert.level"
    cond = f"max({level},{WINDOW})>={lo}" + (f" and max({level},{WINDOW})<={hi}" if hi else "")
    return f"length(last(/{TEMPLATE}/wazuh.alert))>0 and {cond}"


def ensure_template(api: ZabbixAPI) -> str:
    found = api.call("template.get", {"filter": {"host": TEMPLATE}, "output": ["templateid", "description"]})
    if found:
        if not found[0].get("description", "").startswith(MARK):
            raise ZabbixError(f"template {TEMPLATE!r} exists but was not created by kiz")
        tid = found[0]["templateid"]
    else:
        tid = api.call("template.create", {
            "host": TEMPLATE, "groups": [{"groupid": _ensure_template_group(api)}],
            "description": f"{MARK}. Wazuh alerts sent by the wazuh-forward container; do not edit by hand.",
        })["templateids"][0]
    have = {i["key_"]: i["itemid"] for i in api.call("item.get", {"templateids": [tid], "output": ["itemid", "key_"]})}
    for it in ITEMS:
        body = {"name": it["name"], "trapper_hosts": SENDER, "history": "30d", "tags": it["tags"]}
        if it["key_"] in have:
            api.call("item.update", {"itemid": have[it["key_"]], **body})
        else:
            api.call("item.create", {"hostid": tid, "key_": it["key_"], "type": 2, "value_type": it["value_type"], **body})
    triggers = {t["description"]: t["triggerid"] for t in
                api.call("trigger.get", {"templateids": [tid], "output": ["triggerid", "description"]})}
    for desc, prio, lo, hi in BANDS:
        rng = f"レベル {lo} 以上" if hi is None else f"レベル {lo}〜{hi}"
        body = {"expression": expression(lo, hi), "priority": prio, "tags": TAGS,
                "comments": COMMENT.format(range=rng, window=WINDOW.replace("m", " 分")),
                "opdata": "", "manual_close": 1}
        if desc in triggers:
            api.call("trigger.update", {"triggerid": triggers[desc], **body})
        else:
            api.call("trigger.create", {"description": desc, **body})
    for desc, prio, expr, extra in KIZ_TRIGGERS:
        body = {"expression": expr, "priority": prio, "tags": KIZ_TAGS, "opdata": "", "manual_close": 1, **extra}
        if desc in triggers:
            api.call("trigger.update", {"triggerid": triggers[desc], **body})
        else:
            api.call("trigger.create", {"description": desc, **body})
    return tid


def _host_group(api: ZabbixAPI) -> str:
    found = api.call("hostgroup.get", {"filter": {"name": HOST_GROUP}, "output": ["groupid"]})
    if found:
        return found[0]["groupid"]
    return api.call("hostgroup.create", {"name": HOST_GROUP})["groupids"][0]


def ensure_host(api: ZabbixAPI, tid: str) -> str:
    found = api.call("host.get", {"filter": {"host": HOST}, "output": ["hostid", "description"],
                                  "selectParentTemplates": ["templateid", "host"]})
    if found:
        if not found[0].get("description", "").startswith(MARK):
            raise ZabbixError(f"host {HOST!r} exists but was not created by kiz")
        api.call("host.update", {"hostid": found[0]["hostid"], "templates": [{"templateid": tid}]})
        return found[0]["hostid"]
    return api.call("host.create", {"host": HOST, "groups": [{"groupid": _host_group(api)}],
                                    "templates": [{"templateid": tid}],
                                    "description": f"{MARK}. Receives Wazuh alerts from wazuh-forward."})["hostids"][0]


def apply(api: ZabbixAPI) -> str:
    return ensure_host(api, ensure_template(api))
