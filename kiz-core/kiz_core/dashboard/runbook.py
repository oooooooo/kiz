"""Turn a Zabbix problem group into: kind (icon), cause, next steps with commands, how to verify.

Rules are generic on purpose (they key off trigger tags and names that Zabbix's
official templates use), plus exact steps for kiz's own components.
"""

from __future__ import annotations

import datetime as dt
import re
import shlex

from ..zabbix.selfmon import SERVICE_OF
from ..zabbix import wazuhmon

from ..ports import url
from .. import sources
from ..sources import step

KINDS = ("down", "disk", "resource", "security", "vuln", "eol", "reboot", "other")
KIND_LABEL = {"down": "停止", "disk": "ディスク", "resource": "負荷", "security": "侵入の疑い",
              "vuln": "脆弱性", "eol": "サポート期限", "reboot": "再起動待ち", "other": "その他"}

_KIZ_DOWN = re.compile(r"^KIZ: (?P<component>.+) is down$")


def classify(description: str, tags: list[dict]) -> str:
    t = {(x.get("tag") or "").lower(): (x.get("value") or "").lower() for x in tags}
    d = description.lower()
    if t.get("scope") == "security":
        return "security"
    if t.get("scope") == "availability" or " is down" in d or "not available" in d or "unavailable" in d \
            or "unreachable" in d:
        return "down"
    if t.get("component") in ("storage", "filesystem") or d.startswith("fs [") or "space is" in d or "inode" in d:
        return "disk"
    if t.get("scope") in ("performance", "capacity") or any(w in d for w in ("cpu", "memory", "load", "swap")):
        return "resource"
    if "reboot" in d or "restarted" in d:
        return "reboot"
    return "other"


def _down(description: str, host: str, self_host: bool, login: str = "") -> dict:
    m = _KIZ_DOWN.match(description)
    if m and self_host:
        comp = m.group("component")
        svc = SERVICE_OF.get(comp, "")
        return {
            "next": "止まった部品のログを見て起動し直す",
            "steps": [
                {"text": "状態を確かめます（Exited なら終了コードを見ます。137 はメモリ不足です）。",
                 "cmd": f"./kiz status {shlex.quote(svc) if svc else ''}".strip()},
                {"text": "止まる直前のログを見ます。", "cmd": f"./kiz logs --tail 100 {shlex.quote(svc) if svc else ''}".strip()},
                {"text": "起動し直します。", "cmd": f"./kiz start {shlex.quote(svc) if svc else ''}".strip()},
                {"text": "何度も止まるなら、メモリ不足を疑います（「傾向」タブのメモリも確かめます）。", "cmd": "free -h; sudo dmesg | grep -i oom | tail", "source": sources.shown(sources.KIZ)},
            ],
            "verify": "3 分以内にこの項目が消え、Teams に「RESOLVED」が届けば直っています。",
            "where": "kiz server （kiz のフォルダで ./kiz を実行）",
        }
    if "agent" in description.lower():
        return {
            "next": "対象サーバの監視エージェントを確かめる",
            "steps": [
                {"text": "サーバ自体が動いているか（ping・SSH できるか）を確かめます。", "cmd": f"ssh -- {shlex.quote(login or host)} uptime"},
                {"text": "エージェントが動いているかを確かめます。", "cmd": "sudo systemctl status zabbix-agent2", "source": sources.shown(sources.ZABBIX_AGENT)},
                {"text": "止まっていれば起動し、ログを見ます。", "cmd": "sudo systemctl restart zabbix-agent2 && sudo journalctl -u zabbix-agent2 -n 50",
                 "source": sources.shown(sources.ZABBIX_AGENT)},
                {"text": "kiz server へ TCP 10051 で届くか（ファイアウォール）を確かめます（KIZ_SERVER を、kiz server の住所に書き換えます）。",
                 "cmd": "nc -vz KIZ_SERVER 10051", "source": sources.shown(sources.KIZ)},
            ],
            "verify": "数分でこの項目が消えれば直っています。",
            "where": host,
        }
    return {
        "next": "サービスの状態とログを確かめる",
        "steps": [
            {"text": "根拠の値と原因の説明で、何がいつから変わったかを確かめます。", "cmd": ""},
            {"text": "該当サービスの状態とログを見ます。", "cmd": "sudo systemctl --failed; sudo journalctl -p err -n 50",
             "source": sources.shown(sources.SYSTEMCTL)},
        ],
        "verify": "この項目が消えれば直っています。",
        "where": host,
    }


# greedy: a disk name may itself contain "]: " or a line break; but not into the next "FS [": a card of two problems of a
# disk names it twice
_FS = re.compile(r"FS \[((?:(?!FS \[).)+)\]: ", re.S)


def _mount_point(description: str, self_host: bool) -> str:
    """The disk the problem is about, as seen on that server (kiz server sees its own under /hostfs)."""
    m = _FS.search(description)
    path = m.group(1) if m else "/"
    if self_host and (path == "/hostfs" or path.startswith("/hostfs/")):
        path = path.removeprefix("/hostfs") or "/"
    return path


def _disk(description: str, host: str, self_host: bool) -> dict:
    path = _mount_point(description, self_host)
    # the server says the name: one that is no path could be an option (find -delete), whatever the quotes
    known = path.startswith("/")
    mp = shlex.quote(path)   # -x: stay on that disk, so start on it
    steps = [
        step("どこが増えているかを確かめます。", f"sudo du -xh {mp} --max-depth=3 2>/dev/null | sort -h | tail -20", sources.KIZ)
        if known else step("ディスクごとの使用率を確かめます。", "df -h; df -i", sources.DF),
        step("古いシステムログを減らします。", "sudo journalctl --vacuum-size=500M", sources.JOURNALCTL),
    ]
    if known and "inode" in description.lower():   # full of small files, not of bytes
        steps.insert(0, step("ファイルの数が多い場所を確かめます（ファイル 1 つにつき inode を 1 つ使います）。",
                             f"sudo find {mp} -xdev -printf '%h\\n' 2>/dev/null | sort | uniq -c | sort -n | tail -20", sources.KIZ))
    if self_host:
        steps.append(step("使っていない Docker イメージをすべて消します（コンテナが使っているものは残り、切り戻し用に残したものは消えます）。", "docker image prune -a",
                          sources.DOCKER_PRUNE))
    else:
        steps.append(step("アプリのログが増え続けているなら、logrotate で切り替える設定を入れます。",
                          "ls -lhS /var/log | head; sudo logrotate -d /etc/logrotate.conf", sources.KIZ))
    return {"next": "増えている場所を見つけて消す・切り替える", "steps": steps,
            "verify": "使用率が警告の値を下回ると、この項目は自動で消えます。「傾向」タブで増え方も確かめてください。",
            "where": host}


def _resource(description: str, host: str, self_host: bool) -> dict:
    d = description.lower()
    if "memory" in d or "swap" in d:
        cmd = "ps aux --sort=-%mem | head -15"
        text = "メモリを多く使っているプロセスを確かめます。"
    else:
        cmd = "top -b -n 1 -o %CPU | head -20"
        text = "CPU を多く使っているプロセスを確かめます。"
    steps = [step(text, cmd, sources.KIZ),
             {"text": "一時的な処理（バッチ・検査）なら、終わるのを待ちます。続くなら、そのプロセスのログを見ます。", "cmd": ""}]
    if self_host:
        steps.append({"text": "コンテナごとの使用量を確かめます。", "cmd": "docker stats --no-stream", "source": sources.shown(sources.DOCKER_STATS)})
    return {"next": "使っているプロセスを特定する", "steps": steps,
            "verify": "値が下がるとこの項目は自動で消えます。", "where": host}


def _other(description: str, host: str, self_host: bool) -> dict:
    return {"next": "原因の説明と根拠の値を確かめる",
            "steps": [{"text": "原因の説明と根拠の値で、何がいつから変わったかを確かめます。", "cmd": ""},
                      {"text": "値の増え方は「傾向」タブで確かめます。", "cmd": ""}],
            "verify": "原因を取り除くと、この項目は自動で消えます。", "where": host}


def wazuh_events(since: str, until: str = "now", levels: tuple[int, int | None] | None = None) -> str:
    """Wazuh's screen opened on the alerts (a list of server, level, description and source IP) from since to until: ISO 8601 in
    UTC, or Wazuh's "now" / "now-30m". levels: (lowest, highest or None) narrows the list by the rule's level (the
    index holds every level, those kiz does not send too), as the query (_q, KQL). Discover, not Threat Hunting: on
    Wazuh 4.14 a URL opened in a new tab or through the login page lost Threat Hunting's query and filters (it keeps
    only the time), and Discover kept both (checked on the dev EC2, 2026-11-22). Checked again whenever
    WAZUH_VERSION changes (docs/development.md)."""
    def at(t):
        return t if t.startswith("now") else f"'{t}'"
    link = (f"{url('wazuh')}/app/data-explorer/discover#?_a=(discover:(columns:!(agent.name,rule.level,rule.description,data.srcip),"
            "isDirty:!f,sort:!()),metadata:(indexPattern:'wazuh-alerts-*',view:discover))"
            f"&_g=(time:(from:{at(since)},to:{at(until)}))")
    if levels:
        lo, hi = levels
        kql = f"rule.level>={lo}" + (f" and rule.level<={hi}" if hi else "")
        link += f"&_q=(query:(language:kuery,query:'{kql.replace(' ', '%20')}'))"   # copied as one word
    return link


def window_seconds() -> int:
    """The time the alert triggers look back (wazuhmon.WINDOW, in minutes)."""
    return int(wazuhmon.WINDOW.rstrip("m")) * 60


def _login(lang: str) -> str:
    """How a user opens Wazuh's screen from the PC: kiz's own words, no menu of the screen."""
    if lang == "en":
        return ("Keep `ssh kiz` running on your PC (not needed when kiz server is this PC), open the URL below and log in "
                "as `admin` with `KIZ_WAZUH_ADMIN_PASSWORD` in kiz server's `.env`: ")
    return ("PC で `ssh kiz` を実行してつないだまま（kiz server がこの PC なら要りません）、下の URL を開き、`admin` と、"
            "kiz server の `.env` の `KIZ_WAZUH_ADMIN_PASSWORD` でログインすると、")


def _iso(clock: float) -> str:
    return dt.datetime.fromtimestamp(clock, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _list_step(band: tuple, since: int | None, look: str) -> dict:
    """Every alert of the band's levels, from the triggers' window before the problem came; look: what to see in it."""
    return {"text": f"{_login('ja')}この項目が出た {window_seconds() // 60} 分前からの、このレベルのアラートが一覧で出ます。{look}",
            "cmd": wazuh_events(_iso(since - window_seconds()) if since else f"now-{wazuhmon.WINDOW}", levels=band[1:])}


def _security(description: str, host: str, self_host: bool, since: int | None = None) -> dict:
    """Wazuh alerts forwarded to Zabbix (host "KIZ Wazuh alerts"); the evidence is the newest alerts' summaries. The link
    opens Wazuh's alerts of the card's levels from the triggers' window before the problem came; Zabbix's own
    security triggers (/etc/passwd changed) get no link: Wazuh's list has nothing for them."""
    band = wazuhmon.band(description)
    return {
        "next": "警告の中身を確かめる",
        "steps": [
            {"text": "根拠の行で、どのサーバ（agent）の、どのルールか、どこから（from）かを確かめます。", "cmd": ""},
            *([_list_step(band, since, "同じ台、同じ内容、同じ送り元の行が続いていないかを見ます。")] if band else []),
            {"text": "kiz server で、直近の警告をそのまま見ることもできます。",
             "cmd": "./kiz exec -T wazuh.manager tail -n 20 /var/ossec/logs/alerts/alerts.log"},
            {"text": "不正なアクセスなら、送り元の IP を止め、狙われたアカウントのパスワードや鍵を替えます。誤検知で何度も出るなら、侵入検知のルールの調整が要ります。", "cmd": ""},
        ],
        "verify": "同じレベルの警告が 30 分出なければ、この項目は自動で消えます。",
        "where": host,
    }


def _kiz_agent_limit(description: str, host: str, self_host: bool) -> dict:
    """zabbix/wazuhmon.py LIMIT: one problem per server, named in the problem (the evidence)."""
    return {
        "next": "多く送った台を確かめる",
        "steps": [
            {"text": "根拠の行で、どの台の kiz agent が、何を超えたかを確かめます。その日の超えた分は残っていません。", "cmd": ""},
            {"text": "その台に、侵入の疑いのカードが出ていないかを見ます。乗っ取られた台は、大量に送って kiz server の"
                     "ディスクを埋めようとすることがあります。", "cmd": ""},
            {"text": "kiz server で、台ごとの状態を確かめます。", "cmd": "./kiz scan"},
        ],
        "verify": "kiz server の日付（UTC）が変わると（日本時間の 9 時）、この項目は自動で消えます。その日にまた超えれば、また出ます。",
        "where": "kiz server",
    }


def _kiz_forward(description: str, host: str, self_host: bool) -> dict:
    """zabbix/wazuhmon.py FORWARD: the forwarder stopped, hangs, cannot save, or alerts were refused or not sent (its
    heartbeat stopped; wazuh.waiting_reason). The evidence is its last reason (collect.py, i18n.localize)."""
    card = forward_card("ja")
    return {k: card[k] for k in ("next", "steps", "verify", "where")}   # i18n.localize sets the rest by language


def forward_card(lang: str, alerts: tuple[str, str] | None = None) -> dict:
    """The FORWARD card in the viewer's language (i18n.localize; the reason it names is translated there too). The
    steps name words the translated reasons use (tests/test_i18n.py checks them). alerts: the time range of the alerts
    the reason names (wazuh_events), or None when it names none (that step is left out)."""
    from ..wazuh import MIN_LEVEL   # the levels the forwarder sends
    link = wazuh_events(*alerts, levels=(MIN_LEVEL, None)) if alerts else None   # None: the step is left out below
    if lang == "en":
        card = {
            "title": "KIZ: Wazuh's alerts are not all forwarded and kept", "kindLabel": "kiz itself", "levelLabel": "High",
            "cause": "For 30 minutes, kiz server has not sent Wazuh's alerts to Zabbix, or has not saved where it read "
                     "them, the OS configuration checks or the kiz agents' lines. Or kiz server stopped sending alerts "
                     "Zabbix refused. Suspected intrusions may not show on the dashboard. The evidence is the last "
                     "reason.",
            "next": "Check kiz server's disk and parts",
            "steps": [
                {"text": "If the evidence line names what kiz server could not save, check what and why (No space left "
                         "on device: the disk is full).", "cmd": ""},
                {"text": "If the evidence line names alerts and a time, those alerts did not reach the dashboard. "
                         f"{_login('en')}the alerts of that time are listed.", "cmd": link},
                {"text": "Check kiz server's free disk space.", "cmd": "df -h", "source": sources.shown(sources.DF_EN)},
                {"text": "Check that kiz server's parts run.", "cmd": "./kiz status"},
                {"text": "If the evidence line's time is after this card came and the reason says refused, set kiz "
                         "server up again.", "cmd": "./kiz update"},
            ],
            "verify": "Once fixed, this card clears within 30 minutes. When kiz server stopped sending alerts, the card "
                      "clears 35 minutes later if no other alert fails (a few to 20 minutes after it came). Even then, "
                      "the alerts it stopped sending do not come back.",
            "where": "kiz server",
        }
    else:
        card = {
            "title": "KIZ: Wazuh のアラートの一部を送れていないか、残せていない", "kindLabel": "kiz 自身", "levelLabel": "High",
            "cause": "kiz server が 30 分、Wazuh のアラートを Zabbix に送れていないか、アラートを読んだ位置・OS の設定の検査・"
                     "kiz agent の行を保存できていません。または、Zabbix が断ったアラートを、kiz server が送るのをやめました。"
                     "侵入の疑いがダッシュボードに出ないことがあります。根拠は最後の理由です。",
            "next": "kiz server のディスクと部品を確かめる",
            "steps": [
                {"text": "根拠の行に「保存できなかったもの」があれば、何をなぜ保存できなかったかを確かめます（No space left on "
                         "device ならディスクが一杯です）。", "cmd": ""},
                {"text": "根拠の行にアラートの件数と時刻があれば、そのアラートはダッシュボードに届いていません。"
                         f"{_login('ja')}その時刻のアラートが一覧で出ます。", "cmd": link},
                {"text": "kiz server のディスクの空きを確かめます。", "cmd": "df -h", "source": sources.shown(sources.DF)},
                {"text": "kiz server の部品が動いているかを確かめます。", "cmd": "./kiz status"},
                {"text": "根拠の行の時刻がこの項目の出た時刻より後で、理由に「断りました」とあれば、kiz server で設定を入れ直します。",
                 "cmd": "./kiz update"},
            ],
            "verify": "直ると 30 分以内に、この項目は自動で消えます。kiz server がアラートを送るのをやめたときは、そのあと 35 分、"
                      "ほかに送れないアラートがなければ消えます（この項目が出てから数分〜20 分）。消えても、送るのをやめた"
                      "アラートは戻りません。",
            "where": "kiz server",
        }
    if not alerts:   # the reason names no alert: nothing to look up on Wazuh's screen
        card["steps"] = [st for st in card["steps"] if st["cmd"] is not None]
    return card


def _kiz_agent_lost(description: str, host: str, self_host: bool) -> dict:
    """zabbix/wazuhmon.py LOST: kiz server gave up lines it could not write (its disk or the folder's owner)."""
    return {
        "next": "kiz server のディスクと保存先を確かめる",
        "steps": [
            {"text": "根拠の行で、どの台の行を、なぜ残せなかったかを確かめます（No space left on device ならディスクが一杯です）。", "cmd": ""},
            {"text": "kiz server のディスクの空きを確かめます。", "cmd": "df -h", "source": sources.shown(sources.DF)},
            {"text": "kiz server の部品が動いているかを確かめます。", "cmd": "./kiz status"},
        ],
        "verify": "kiz server の日付（UTC）が変わると（日本時間の 9 時）、この項目は自動で消えます。直っていなければ、また出ます。",
        "where": "kiz server",
    }


_BUILDERS = {"down": _down, "disk": _disk, "resource": _resource, "security": _security}
def _ssh_guessing(description: str, host: str, self_host: bool, since: int | None = None) -> dict:
    """zabbix/wazuhmon.py GUESS: did one get in, and are passwords taken at all?"""
    seen_from = f"@{since - window_seconds()}" if since else "-24h"
    key_only = "-o ControlPath=none -o PasswordAuthentication=no -o KbdInteractiveAuthentication=no"   # no shared connection
    return {
        "next": "ログインされていないかを確かめ、パスワードでのログインを止める",
        "steps": [
            step("根拠の行で、狙われているサーバと、試している相手（from）を確かめます。根拠は 6 行までです。"),
            _list_step(wazuhmon.band(description), since, "ほかの種類のアラートも混じります。狙われているサーバが、根拠の行のほかにもないかを見ます。"),
            step(f"狙われているサーバで、{'この項目が出る少し前から' if since else 'この 24 時間に'}ログインできた記録を見ます。知らない相手の行があれば、侵入されています。",
                 f"sudo journalctl -t sshd -t sshd-session --since={seen_from} | grep Accepted", sources.KIZ),
            step("そのサーバの設定が、パスワードのログインを許しているかを確かめます。どちらかが yes なら、許しています。",
                 "sudo sshd -T | grep -iE '^(passwordauthentication|kbdinteractiveauthentication) '", sources.KIZ),
            step("一部の利用者だけに許す設定（Match の中の行）は、sshd -T には出ないので、行を探します。sshd -T が 2 つとも no で、ここに yes の行が出なければ、"
                 "設定は直さずに、SSH サーバへの反映の手順だけをします（直したあと反映していないと、まだパスワードで入れます）。"
                 "AuthenticationMethods の行が出たら、鍵とパスワードの両方を求めている利用者がいるかもしれず、止めるとその利用者が入れなくなるので、この先の手順をせずに、その行をどうするかを先に決めます。",
                 "sudo grep -RinE '^[[:space:]]*(AuthenticationMethods|(PasswordAuthentication|KbdInteractiveAuthentication|"
                 "ChallengeResponseAuthentication)[[:space:]=]+.?yes)' /etc/ssh", sources.KIZ),
            step(f"そのサーバにつないだままにして、PC の別の端末で、いつもの ssh のコマンドに {key_only} を付けて実行し、鍵だけで入れることを確かめます。"
                 "入れなければ、この先の手順をせずに、先に鍵を登録します。"),
            step("/etc/ssh/sshd_config の 1 行目に PasswordAuthentication no、2 行目に KbdInteractiveAuthentication no と書き、見つけた yes の行は、"
                 "行の頭に # を付けて止めます（ほかのファイルの行は、そのファイルを開いて止めます）。", "sudoedit /etc/ssh/sshd_config", sources.KIZ),
            step("設定に誤りがないことを確かめ、SSH サーバに反映します（誤りがあれば、反映せずに止まります。RHEL 系では ssh.service を sshd.service に替えます）。",
                 "sudo sshd -t && sudo systemctl restart ssh.service", sources.UBUNTU_SSH),
            step("つないだままの端末を閉じる前に、PC の別の端末で、鍵だけの ssh をもう一度実行します。入れなければ、つないだままの端末で設定を元に戻し、もう一度反映します。"),
            step("SSH に入る場所が決まっているなら、ファイアウォールで SSH のポートをその IP アドレスだけに開けます。試されること自体がなくなります。"),
        ],
        "verify": "新しい警告が 30 分出なければ、この項目は自動で消えます。パスワードでのログインを止めても、SSH のポートが開いていれば、試されるたびにまた出ます。",
        "where": host,
    }


# kiz's own problems (zabbix/wazuhmon.py KIZ_TRIGGERS), by their description
_KIZ_BUILDERS = {wazuhmon.LIMIT: _kiz_agent_limit, wazuhmon.FORWARD: _kiz_forward, wazuhmon.LOST: _kiz_agent_lost}


def guidance(kind: str, description: str, host: str, self_host: bool, login: str = "", since: int | None = None) -> dict:
    """host: the place as the dashboard names it; login: the ssh name the commands log in by (host when none); since:
    when the problem came (the links to Wazuh's alerts start from it)."""
    if description in _KIZ_BUILDERS:
        return _KIZ_BUILDERS[description](description, host, self_host)
    if kind == "down":
        return _down(description, host, self_host, login)
    if description == wazuhmon.GUESS:
        return _ssh_guessing(description, host, self_host, since)
    if kind == "security":
        return _security(description, host, self_host, since)
    return _BUILDERS.get(kind, _other)(description, host, self_host)
