"""Channel plugin registry. To add a channel type: write a Channel subclass and list it here."""

from .base import Channel, ChannelError
from .pagerduty import PagerDuty
from .slack import Slack
from .teams_workflow import TeamsWorkflow
from .webhook import Webhook

CHANNEL_TYPES: dict[str, type[Channel]] = {
    cls.type_name: cls for cls in (TeamsWorkflow, Slack, PagerDuty, Webhook)
}

__all__ = ["CHANNEL_TYPES", "Channel", "ChannelError"]
