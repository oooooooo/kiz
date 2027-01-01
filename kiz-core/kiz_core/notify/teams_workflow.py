"""Microsoft Teams via a Workflows "When a Teams webhook request is received" trigger.

(Office 365 connectors / classic Incoming Webhooks were retired in May 2026.)

One request carries both shapes a flow may read: attachments[].content, the Adaptive Card that the standard
templates ("Send webhook alerts to a channel / chat") post, and "title" / "text", for flows that build a message
from triggerBody()?['title'] and triggerBody()?['text']. A flow ignores what it does not read. With one shape
chosen by a setting, the other kind of flow posted a blank message, and a config written again lost the setting.
"""

# The old setting that chose one shape: still accepted (configs have it), no longer needed.
FORMATS = ("adaptive_card", "title_text")

import json

from ..events import Event
from .base import Channel

_COLOR = {"critical": "attention", "high": "attention", "warning": "warning", "info": "default"}


def title_text(event: Event) -> dict:
    status = "RESOLVED" if event.resolved else event.severity.upper()
    lines = [event.message] if event.message else []
    if event.host:
        lines.append(f"Host: {event.host}")
    return {"title": f"[{status}] {event.title}", "text": "\n".join(lines)}


def _run(text: str, **style) -> dict:
    return {"type": "TextRun", "text": text, **style}


def _lines(message: str) -> list[dict]:
    """One RichTextBlock per line (ended by LF, CR LF or CR): tight within a paragraph, a gap after an empty line."""
    blocks, after_text = [], False
    for line in message.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        if line:
            blocks.append({"type": "RichTextBlock", "inlines": [_run(line)],
                           **({"spacing": "None"} if after_text else {})})
        after_text = bool(line)
    return blocks


def card(event: Event) -> dict:
    """Text from outside (a target's file names, Zabbix item values, host names) goes only into TextRuns: Teams reads
    a TextBlock's text and a FactSet's facts as Markdown, so a file name like [x](https://...) became a link
    (2026-11-25). A TextRun's text is shown as it is. Not one TextRun with newlines: no renderer documents keeping them."""
    status = "RESOLVED" if event.resolved else event.severity.upper()
    color = "good" if event.resolved else _COLOR[event.severity]
    body = [{"type": "RichTextBlock", "inlines": [
        _run(f"[{status}] {event.title}", weight="Bolder", size="Medium", color=color)]}]
    body += _lines(event.message)
    # not Zabbix's event ID: a number only its screens use (PagerDuty still gets it, to pair a problem with its end)
    if event.host:
        body.append({"type": "RichTextBlock", "inlines": [_run("Host: ", weight="Bolder"), _run(event.host)]})
    return {
        "type": "message",
        "attachments": [{
            "contentType": "application/vnd.microsoft.card.adaptive",
            "content": {
                "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                "type": "AdaptiveCard",
                "version": "1.4",
                "body": body,
            },
        }],
    }


class TeamsWorkflow(Channel):
    type_name = "teams_workflow"
    required = ("url",)
    secret_fields = ("url",)

    def __init__(self, name: str, cfg: dict):
        super().__init__(name, cfg)
        fmt = cfg.get("format", "adaptive_card")
        if fmt not in FORMATS:
            raise ValueError(f"notify.channels.{name}.format: use one of {', '.join(FORMATS)}")
        self.format = fmt

    def endpoint(self) -> str:
        return self.cfg["url"]

    def payload(self, event: Event) -> dict:
        return {**card(event), **title_text(event)}

    zabbix_script = "var COLOR = " + json.dumps(_COLOR) + ";" + r"""
var e = kizEvent(p);
var st = e.resolved ? 'RESOLVED' : e.severity.toUpperCase();
var tl = [];
if (e.message) { tl.push(e.message); }
if (e.host) { tl.push('Host: ' + e.host); }
var status = e.resolved ? 'RESOLVED' : e.severity.toUpperCase();
function run(text, style) {   // _run() in card(): text from outside goes only into TextRuns
    var r = {type: 'TextRun', text: text};
    for (var k in style || {}) { r[k] = style[k]; }
    return r;
}
var body = [{type: 'RichTextBlock', inlines: [run('[' + status + '] ' + e.title,
             {weight: 'Bolder', size: 'Medium', color: e.resolved ? 'good' : COLOR[e.severity]})]}];
var afterText = false;
e.message.replace(/\r\n?/g, '\n').split('\n').forEach(function (line) {   // _lines()
    if (line) {
        var b = {type: 'RichTextBlock', inlines: [run(line)]};
        if (afterText) { b.spacing = 'None'; }
        body.push(b);
    }
    afterText = !!line;
});
if (e.host) { body.push({type: 'RichTextBlock', inlines: [run('Host: ', {weight: 'Bolder'}), run(e.host)]}); }
return kizPost(p.url, {type: 'message', attachments: [{
    contentType: 'application/vnd.microsoft.card.adaptive',
    content: {'$schema': 'http://adaptivecards.io/schemas/adaptive-card.json', type: 'AdaptiveCard',
              version: '1.4', body: body}}],
    title: '[' + st + '] ' + e.title, text: tl.join('\n')});
"""
