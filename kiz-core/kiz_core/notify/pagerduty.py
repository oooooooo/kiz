"""PagerDuty Events API v2 (phone / SMS / app paging is configured in PagerDuty)."""

from ..events import Event
from .base import Channel

ENQUEUE_URL = "https://events.pagerduty.com/v2/enqueue"
_PD_SEVERITY = {"critical": "critical", "high": "error", "warning": "warning", "info": "info"}


class PagerDuty(Channel):
    type_name = "pagerduty"
    required = ("routing_key",)
    secret_fields = ("routing_key",)

    def endpoint(self) -> str:
        return ENQUEUE_URL

    def payload(self, event: Event) -> dict:
        body = {
            "routing_key": self.cfg["routing_key"],
            "event_action": "resolve" if event.resolved else "trigger",
            "dedup_key": f"kiz-{event.event_id}" if event.event_id else None,
            "payload": {
                "summary": event.title[:1024],
                "source": event.host or event.source,
                "severity": _PD_SEVERITY[event.severity],
                "custom_details": {"message": event.message, "category": event.category},
            },
        }
        if body["dedup_key"] is None:
            del body["dedup_key"]
        return body

    zabbix_script = r"""
var e = kizEvent(p);
var SEV = {critical: 'critical', high: 'error', warning: 'warning', info: 'info'};
return kizPost('https://events.pagerduty.com/v2/enqueue', {
    routing_key: p.routing_key,
    event_action: e.resolved ? 'resolve' : 'trigger',
    dedup_key: 'kiz-' + e.event_id,
    payload: {summary: e.title.substring(0, 1024), source: e.host || 'zabbix',
              severity: SEV[e.severity], custom_details: {message: e.message}}
});
"""
