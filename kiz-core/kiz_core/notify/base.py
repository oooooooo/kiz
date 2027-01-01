"""Channel plugin base class.

A channel type implements two delivery paths from ONE place, so they never drift:
  * send(event)        -> direct path from kiz-core (heartbeat, backup for urgent alerts)
  * zabbix_script      -> JavaScript webhook media type that Zabbix runs for normal alerts
"""

from __future__ import annotations

import http.client
import json
import urllib.error
import urllib.request

from ..events import ZABBIX_TO_KIZ, Event

# Parameters every Zabbix webhook receives. Values are Zabbix macros.
ZABBIX_COMMON_PARAMS = [
    {"name": "subject", "value": "{ALERT.SUBJECT}"},
    {"name": "message", "value": "{ALERT.MESSAGE}"},
    {"name": "nseverity", "value": "{EVENT.NSEVERITY}"},
    {"name": "host", "value": "{HOST.NAME}"},
    {"name": "event_id", "value": "{EVENT.ID}"},
    {"name": "event_value", "value": "{EVENT.VALUE}"},
]

# Shared JS helpers (Zabbix webhooks run ES5 JavaScript in Duktape).
ZABBIX_JS_PRELUDE = "var KIZ_SEV = " + json.dumps({str(z): k for z, k in ZABBIX_TO_KIZ.items()}) + ";" + r"""
function kizTidy(m) {   // events.tidy: no *UNKNOWN* line (a macro with no value), no run of empty lines
    var lines = String(m || '').split('\n').filter(function (l) { return l.indexOf('*UNKNOWN*') < 0; });
    return lines.join('\n').replace(/\n{3,}/g, '\n\n').replace(/^\s+|\s+$/g, '');
}
function kizEvent(p) {
    return {
        severity: KIZ_SEV[p.nseverity] || 'info',
        title: p.subject || '(no subject)',
        message: kizTidy(p.message),
        host: p.host || '',
        event_id: p.event_id || '',
        resolved: p.event_value === '0'
    };
}
function kizPost(url, body, headers) {
    var req = new HttpRequest();
    req.addHeader('Content-Type: application/json');
    (headers || []).forEach(function (h) { req.addHeader(h); });
    var resp = req.post(url, JSON.stringify(body));
    var status = req.getStatus();
    if (status < 200 || status >= 300) {
        throw 'HTTP ' + status;   // not the body: a receiver may echo the URL or key back
    }
    return 'OK';
}
"""


class ChannelError(RuntimeError):
    pass


class Channel:
    type_name = ""
    required = ()       # config keys that must be present
    secret_fields = ()  # config keys stored as Zabbix secret macros, never in plain params
    zabbix_script = ""  # JS body; `kizEvent(p)` and `kizPost(...)` are available

    def __init__(self, name: str, cfg: dict):
        self.name = name
        self.cfg = cfg
        missing = [k for k in self.required if not cfg.get(k)]
        if missing:
            raise ValueError(f"notify.channels.{name}: missing {', '.join(missing)}")
        # The URL is a secret (it carries the signature): say what is wrong, never show it.
        if "url" in cfg and not str(cfg["url"]).startswith("https://"):
            raise ValueError(f"notify.channels.{name}.url: must start with https:// (check the value in .env)")

    # --- direct path -------------------------------------------------------
    def payload(self, event: Event) -> dict:
        raise NotImplementedError

    def endpoint(self) -> str:
        raise NotImplementedError

    def send(self, event: Event) -> None:
        post_json(self.endpoint(), self.payload(event))

    # --- Zabbix path -------------------------------------------------------
    def zabbix_parameters(self, macro_name) -> list[dict]:
        """macro_name(field) -> '{$KIZ_...}' secret macro holding that field's value."""
        params = list(ZABBIX_COMMON_PARAMS)
        params += [{"name": f, "value": macro_name(f)} for f in self.secret_fields]
        params += [{"name": k, "value": v} for k, v in self.zabbix_options().items()]
        return params

    def zabbix_options(self) -> dict[str, str]:
        """Non-secret per-channel options passed to the Zabbix script as plain parameters."""
        return {}

    def full_zabbix_script(self) -> str:
        return ZABBIX_JS_PRELUDE + "\nvar p = JSON.parse(value);\n" + self.zabbix_script


def post_json(url: str, body: dict, headers: dict | None = None, timeout: float = 15) -> None:
    """POST JSON. Errors carry only a status or a kind of failure: the URL (a secret), and the
    receiver's reply (which may echo it), never reach logs or the screen. `from None` keeps the
    original exception, which shows the URL, out of tracebacks too."""
    data = json.dumps(body).encode()
    try:
        req = urllib.request.Request(url, data=data, method="POST",
                                     headers={"Content-Type": "application/json", **(headers or {})})
        with urllib.request.urlopen(req, timeout=timeout) as resp:   # https only (checked when the config is read)  # nosec B310
            if not 200 <= resp.status < 300:
                raise ChannelError(f"HTTP {resp.status}")
    except ChannelError:
        raise
    except urllib.error.HTTPError as e:
        raise ChannelError(f"HTTP {e.code}") from None
    except urllib.error.URLError as e:
        why = e.reason.strerror if isinstance(e.reason, OSError) and e.reason.strerror else type(e.reason).__name__
        raise ChannelError(f"connection failed: {why}") from None
    except (ValueError, OSError, http.client.HTTPException) as e:   # e.g. InvalidURL, "unknown url type"
        raise ChannelError(f"the URL cannot be used ({type(e).__name__}); check it in .env") from None
