"""Slack incoming webhook."""

from ..events import Event
from .base import Channel

_ICON = {"critical": ":rotating_light:", "high": ":red_circle:", "warning": ":warning:", "info": ":information_source:"}


def _plain(text: str) -> str:
    """Text from outside (file, disk and server names), shown as it is: Slack reads <...> as links and mentions, and
    asks for these three to be replaced (https://docs.slack.dev/messaging/formatting-message-text/#escaping)."""
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def text(event: Event) -> str:
    icon = ":white_check_mark:" if event.resolved else _ICON[event.severity]
    status = "RESOLVED" if event.resolved else event.severity.upper()
    lines = [f"{icon} *[{status}] {_plain(event.title)}*"]
    if event.message:
        lines.append(_plain(event.message))
    if event.host:
        lines.append(f"Host: `{_plain(event.host)}`")
    return "\n".join(lines)


class Slack(Channel):
    type_name = "slack"
    required = ("url",)
    secret_fields = ("url",)

    def endpoint(self) -> str:
        return self.cfg["url"]

    def payload(self, event: Event) -> dict:
        return {"text": text(event)}

    zabbix_script = r"""
var e = kizEvent(p);
var ICON = {critical: ':rotating_light:', high: ':red_circle:', warning: ':warning:', info: ':information_source:'};
function plain(s) { return s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;'); }   // _plain()
var status = e.resolved ? 'RESOLVED' : e.severity.toUpperCase();
var lines = [(e.resolved ? ':white_check_mark:' : ICON[e.severity]) + ' *[' + status + '] ' + plain(e.title) + '*'];
if (e.message) { lines.push(plain(e.message)); }
if (e.host) { lines.push('Host: `' + plain(e.host) + '`'); }
return kizPost(p.url, {text: lines.join('\n')});
"""
