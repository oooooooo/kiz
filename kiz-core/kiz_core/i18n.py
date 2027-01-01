"""The dashboard's languages: Japanese and English. kiz server's default is config/kiz.toml's [general] lang; each
viewer can switch (the page sends ?lang=). Moved so far: kiz's own problem "not all forwarded and kept"
(dashboard/runbook.py forward_card, and the forwarder's reasons below); the rest is Japanese in both (TODO.md)."""

from __future__ import annotations

import datetime as dt
import logging
import re
import os
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

log = logging.getLogger(__name__)

LANGS = ("ja", "en")
DEFAULT_LANG = "ja"


def choose(asked: str | None, default: str) -> str:
    return asked if asked in LANGS else default


def site(env=os.environ) -> tuple[str, str]:
    """(lang, timezone) of kiz server: ./kiz writes kiz.toml's into KIZ_LANG and KIZ_TIMEZONE for kiz-dashboard (a
    change recreates it). A value check-config would refuse falls back to Japanese or UTC, and says so."""
    lang, tz = env.get("KIZ_LANG") or DEFAULT_LANG, env.get("KIZ_TIMEZONE") or "UTC"
    if lang not in LANGS:
        log.warning("KIZ_LANG=%r is not a language of the dashboard; Japanese (check-config says why)", lang)
        lang = DEFAULT_LANG
    try:
        ZoneInfo(tz)
    except (ZoneInfoNotFoundError, ValueError):
        log.warning("KIZ_TIMEZONE=%r is not a time zone; UTC (check-config says why)", tz)
        tz = "UTC"
    return lang, tz


# The forwarder's reasons (wazuh.py: NOT_SENT, waiting_reason, read_batch, Spool.error), in English as it sends them
_T = r"\d{4}-\d\d-\d\d \d\d:\d\d"
SPAN = re.compile(rf"(\d+) Wazuh alerts? of ({_T})(?: to ({_T}))? UTC")
_TAIL = r"(?=; the OS configuration checks: |; the read position of Wazuh's alerts: |\x00|$)"   # the next part
# where one of the forwarder's sentences ends and the next begins (in Japanese 。; inside a list 、)
_SENTENCE = re.compile(rf"; (?=Zabbix |kiz server could not save |{SPAN.pattern})")
# Japanese for each (pattern, words): {span} is the alerts and their time; {1}… the pattern's own groups after the span's
_JA = [   # in this order: the parts inside first, then the sentences that hold them
    (re.compile(r" ?\(its folder could not be opened\)"), lambda m, span: "（保存先のフォルダを開けませんでした）"),
    (re.compile(r"; and (\d+) more servers"), lambda m, span: f"、ほか {m.group(1)} 台"),
    (re.compile(rf"kiz server could not keep the kiz agent's lines of (.+?){_TAIL}"),
     lambda m, span: f"kiz agent の行（{m.group(1).replace('; ', '、')}）"),
    (re.compile(r"the OS configuration checks: ([^;\x00]*)"), lambda m, span: f"OS の設定の検査の結果（{m.group(1)}）"),
    (re.compile(r"the read position of Wazuh's alerts: ([^;\x00]*)"),
     lambda m, span: f"Wazuh のアラートを読んだ位置（{m.group(1)}）"),
    (re.compile(r"kiz server could not save "), lambda m, span: "kiz server が保存できなかったもの："),
    (re.compile(rf"Zabbix refused ({SPAN.pattern}); they go again"),
     lambda m, span: f"Zabbix が {span}を断りました。kiz server が送り直しています"),
    (re.compile(rf"Zabbix's answer for ({SPAN.pattern}) could not be read; they go again"),
     lambda m, span: f"Zabbix の返事を読めなかったため、kiz server が {span}を送り直しています"),
    # Zabbix says how many of a request it refused, not which: "up to" is "一部か全部"
    (re.compile(rf"Zabbix refused up to ({SPAN.pattern}) (\d+) times; they were not sent \(Wazuh's own screen still has "
                r"them\)"),
     lambda m, span: f"Zabbix が {span}の一部か全部を {m.group(5)} 回断りました。kiz server は送り直すのをやめました"
                     "（Zabbix が受け取った分もあります。侵入検知の画面には残っています）"),
    # an alert is two of Zabbix's values (its level and its text): the user counts alerts
    (re.compile(rf"({SPAN.pattern}) were not sent: more than (\d+) values waited for Zabbix \(Wazuh's own screen still "
                r"has them\)"),
     lambda m, span: f"Zabbix に送るのを待つアラートが上限（{int(m.group(5)) // 2:,} 件）を超えたため、kiz server は古い方の "
                     f"{span}を送るのをやめました（侵入検知の画面には残っています）"),
]


def _local(utc: str, tz: str) -> str:
    t = dt.datetime.strptime(utc, "%Y-%m-%d %H:%M").replace(tzinfo=dt.timezone.utc)
    return t.astimezone(ZoneInfo(tz)).strftime("%Y-%m-%d %H:%M")


def _span(m: re.Match, lang: str, tz: str) -> str:
    n, a, b = int(m.group(1)), _local(m.group(2), tz), m.group(3) and _local(m.group(3), tz)
    if b and b[:10] == a[:10]:
        b = b[11:]   # the same day: its time only
    if lang == "ja":
        return f"{n} 件のアラート（{a}{'〜' + b if b else ''}）"   # its time zone: in the evidence's heading
    return f"{n} Wazuh alert{'' if n == 1 else 's'} of {a}{' to ' + b if b else ''} ({tz})"


def reason(text: str, lang: str, tz: str) -> str:
    """A reason in the viewer's language, its alerts' times in kiz server's time zone. What kiz does not know (the
    system's own words, such as "No space left on device", that the steps name) stays as it came, and so does a
    reason whose time is no time (the page of problems must not fail on one value)."""
    try:
        return _reason(text, lang, tz)
    except (ValueError, OverflowError):   # OverflowError: in kiz server's time zone, before year 1 or after 9999
        return text


def _reason(text: str, lang: str, tz: str) -> str:
    if lang == "ja" and len(text) >= 1000:   # cut by the forwarder (Heartbeat): not half translated
        return text
    if lang == "ja":   # only whole sentences kiz knows: one of an older kiz stays English
        known, text = 0, _SENTENCE.sub("\x00", text)
        for pat, words in _JA:
            text, n = pat.subn(lambda m, words=words: words(m, m.group(1) and SPAN.sub(lambda x: _span(x, lang, tz),
                                                                                         m.group(1))
                                                             if m.re.groups else ""), text)
            known += n
        return text.replace("; ", "、").replace("\x00", "。") if known else text.replace("\x00", "; ")
    return SPAN.sub(lambda m: _span(m, lang, tz), text)


def _alerts_of(text: str) -> tuple[str, str] | None:
    """The time range (UTC, ISO 8601) of the alerts a reason names: from the first one's minute to the minute after the
    last one's (the reason says minutes), for the link to Wazuh's screen (runbook.wazuh_events)."""
    times = [t for m in SPAN.finditer(text) for t in (m.group(2), m.group(3)) if t]
    if not times:
        return None
    try:
        first, last = (dt.datetime.strptime(t, "%Y-%m-%d %H:%M") for t in (min(times), max(times)))
        last += dt.timedelta(minutes=1)
    except (ValueError, OverflowError):   # no time (reason says it as it came): no link rather than a wrong range
        return None
    return tuple(t.strftime("%Y-%m-%dT%H:%M:00.000Z") for t in (first, last))


def localize(state: dict, lang: str, tz: str) -> dict:
    """The cached state (one for every language: Zabbix is asked once) in the viewer's language."""
    from .dashboard import runbook
    from .zabbix import wazuhmon
    groups = []
    for g in state.get("groups", []):
        # by its trigger: Zabbix keeps an open problem's name from when it opened
        if str(g.get("key", "")).endswith("|" + wazuhmon.FORWARD):
            why = g.get("reason")
            # no reason: what was not sent is not known, so the triggers' window before the card came
            alerts = _alerts_of(why["text"]) if why else (
                dt.datetime.fromtimestamp(g.get("since", 0) - runbook.window_seconds(), dt.timezone.utc)
                .strftime("%Y-%m-%dT%H:%M:%S.000Z"), "now")
            g = {**g, **runbook.forward_card(lang, alerts)}
            if why:
                at = dt.datetime.fromtimestamp(why["at"], ZoneInfo(tz)).strftime("%Y-%m-%d %H:%M") if why.get("at") \
                    else ""
                g["evidence"] = [f"最後の理由（{at + '、' + tz if at else '時刻不明'}）：{reason(why['text'], lang, tz)}"
                                 if lang == "ja" else
                                 f"Last reason ({at + ' ' + tz if at else 'time unknown'}): {reason(why['text'], lang, tz)}"]
            else:
                g["evidence"] = ["理由は届いていません（kiz server の部品が止まっているかもしれません）" if lang == "ja"
                                 else "No reason has come (a part of kiz server may have stopped)"]
        groups.append(g)
    return {**state, "groups": groups, "lang": lang} if "groups" in state else {**state, "lang": lang}
