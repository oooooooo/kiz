"""CVSS base scores from Trivy's JSON, for search only (the level still comes from Trivy's Severity)."""
from __future__ import annotations

# Trivy lists scores per source (nvd, ghsa, redhat, ...). Its own SeveritySource goes first, so the score
# agrees with the severity shown; CVSS 3 before 4 because most advisories still publish 3.x.
_SOURCES = ("nvd", "ghsa", "redhat")
_FIELDS = ("V3Score", "V40Score", "V2Score")


def score(vuln: dict) -> float | None:
    """The CVSS base score of one Trivy vulnerability, or None when Trivy has none."""
    by_source = vuln.get("CVSS") or {}
    order = [vuln.get("SeveritySource"), *_SOURCES, *by_source]
    for src in order:
        s = by_source.get(src) or {}
        for field in _FIELDS:
            if isinstance(s.get(field), int | float) and s[field] > 0:
                return float(s[field])
    return None


def highest(vulns: list[dict]) -> float | None:
    scores = [s for s in map(score, vulns) if s is not None]
    return max(scores) if scores else None
