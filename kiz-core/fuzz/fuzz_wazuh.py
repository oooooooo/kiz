"""wazuh-forward reads each alerts.json line (kiz_core.wazuh.parse, items_for): the lines carry what targets sent
(a decoded log's fields, a file's path). Any line: an item list or nothing, never an exception."""

from kiz_core import wazuh


def one(data: bytes) -> None:
    line = data.decode("utf-8", "surrogateescape")
    wazuh.parse(line)
    wazuh.items_for([line])
