"""Generic JSON webhook — the escape hatch for anything without a dedicated plugin."""

from dataclasses import asdict

from ..events import Event
from .base import Channel


class Webhook(Channel):
    type_name = "webhook"
    required = ("url",)
    secret_fields = ("url",)

    def endpoint(self) -> str:
        return self.cfg["url"]

    def payload(self, event: Event) -> dict:
        return {"source": "kiz", "event": asdict(event)}

    zabbix_script = r"""
var e = kizEvent(p);
e.category = 'zabbix';
e.source = 'zabbix';
return kizPost(p.url, {source: 'kiz', event: e});
"""
