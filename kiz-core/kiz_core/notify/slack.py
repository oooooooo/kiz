"""Slack incoming webhook."""

from ..events import Event
from .base import Channel

_ICON = {"critical": ":rotating_light:", "high": ":red_circle:", "warning": ":warning:", "info": ":information_source:"}


def text(event: Event) -> str:
    icon = ":white_check_mark:" if event.resolved else _ICON[event.severity]
    status = "RESOLVED" if event.resolved else event.severity.upper()
    lines = [f"{icon} *[{status}] {event.title}*"]
    if event.message:
        lines.append(event.message)
    if event.host:
        lines.append(f"Host: `{event.host}`")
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
var status = e.resolved ? 'RESOLVED' : e.severity.toUpperCase();
var lines = [(e.resolved ? ':white_check_mark:' : ICON[e.severity]) + ' *[' + status + '] ' + e.title + '*'];
if (e.message) { lines.push(e.message); }
if (e.host) { lines.push('Host: `' + e.host + '`'); }
return kizPost(p.url, {text: lines.join('\n')});
"""
