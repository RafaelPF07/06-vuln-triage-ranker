"""Vulnerability identifier helpers (CVE / GHSA / PYSEC / OSV). PLUMBING."""

from __future__ import annotations

import re
from collections.abc import Iterable

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
GHSA_RE = re.compile(r"^GHSA(-[23456789cfghjmpqrvwx]{4}){3}$")
PYSEC_RE = re.compile(r"^PYSEC-\d{4}-\d+$")

# Lower number = preferred as the display ID. GHSA first because GitHub-reviewed records
# usually carry a CVSS vector; PYSEC records often do not. See docs/DECISIONS.md (ADR-003).
_PREFERENCE = {"GHSA": 0, "PYSEC": 1, "CVE": 2}


def id_kind(vuln_id: str) -> str:
    if CVE_RE.match(vuln_id):
        return "CVE"
    if GHSA_RE.match(vuln_id):
        return "GHSA"
    if PYSEC_RE.match(vuln_id):
        return "PYSEC"
    return vuln_id.split("-", 1)[0] if "-" in vuln_id else "OTHER"


def preferred_id(ids: Iterable[str]) -> str:
    """Pick one display ID from a set of aliases. Deterministic (ties broken alphabetically)."""
    pool = sorted(set(ids))
    if not pool:
        raise ValueError("no ids given")
    return min(pool, key=lambda i: (_PREFERENCE.get(id_kind(i), 9), i))


def alias_groups(records: Iterable[tuple[str, Iterable[str]]]) -> list[set[str]]:
    """Union-find over (id, aliases) pairs. Returns groups of IDs that name the same vuln.

    pip-audit and OSV report the same flaw under several IDs (PYSEC-2021-142, GHSA-8q59-...,
    CVE-2020-14343). Without this step the same vulnerability is counted and ranked twice.
    """
    parent: dict[str, str] = {}

    def find(x: str) -> str:
        parent.setdefault(x, x)
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a: str, b: str) -> None:
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[max(ra, rb)] = min(ra, rb)

    for vid, aliases in records:
        find(vid)
        for a in aliases:
            union(vid, a)

    groups: dict[str, set[str]] = {}
    for x in parent:
        groups.setdefault(find(x), set()).add(x)
    return sorted(groups.values(), key=lambda g: min(g))
