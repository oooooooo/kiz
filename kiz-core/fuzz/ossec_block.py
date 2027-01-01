"""What a kiz line may do to the Wazuh agent's ossec.conf, worked out apart from the lines' awk (the lines kept are
the ones the user wrote, not the ones that awk happens to keep). A line takes a file with none of its marks, or with
one begin mark and one end mark after it, each alone on its line (one mark a line: no other mark in it either), and
no other kiz block's mark between them; it leaves any other file as it was."""

from __future__ import annotations

import re

KIZ_MARK = re.compile(rb"<!-- kiz-[a-z-]+: (begin|end)")   # another kiz line's block: it must not be inside one


def lines(data: bytes) -> list[bytes]:
    """The lines awk reads: none in an empty file, and no empty one after the last newline."""
    if not data:
        return []
    return data.split(b"\n")[:-1] if data.endswith(b"\n") else data.split(b"\n")


def without_block(data: bytes, name: str) -> list[bytes] | None:
    """The lines of <data> other than the block <name> (kiz-crowdsec, kiz-falco), or None when the line must leave
    <data> alone."""
    begin, end = f"<!-- {name}: begin".encode(), f"<!-- {name}: end -->".encode()
    alone = re.compile(rb"[ \t]*<!-- " + re.escape(name.encode()) + rb": (begin[^<>]*|end )-->[ \t\r]*")
    all_lines = lines(data)
    marked = [i for i, x in enumerate(all_lines) if begin in x or end in x]
    if not marked:
        return all_lines
    if (len(marked) != 2 or not all(alone.fullmatch(all_lines[i]) for i in marked)
            or begin not in all_lines[marked[0]] or end not in all_lines[marked[1]]
            or any(KIZ_MARK.search(x) for x in all_lines[marked[0] + 1:marked[1]])):
        return None
    return all_lines[:marked[0]] + all_lines[marked[1] + 1:]
