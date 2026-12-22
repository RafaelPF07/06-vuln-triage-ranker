"""Load the saved evaluation reports and attach the ground-truth labels of ADR-006.

Shared by compute_metrics.py, sensitivity.py and sample_unreachable.py.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import date, timedelta
from pathlib import Path
from typing import Any

from vulnrank.clients.epss import csv_path, read_csv_scores
from vulnrank.clients.kev import parse_feed
from vulnrank.models import (
    Advisory,
    Dependency,
    DepKind,
    EpssScore,
    Finding,
    KevEntry,
    Reachability,
    ReachabilityResult,
    Severity,
    SeverityKind,
    VulnerableSymbol,
)

# "lagged" is the headline scenario, "current" the original one (ADR-006 and its amendment).
SCENARIOS = {
    "lagged": Path("data/processed/eval-lagged"),
    "current": Path("data/processed/eval"),
}
EPSS_DIR = Path("data/raw/epss")
KEV_DIR = Path("data/raw/kev")
THRESHOLD = 0.1  # ADR-006, labels L2 and L3
FOLLOW_UP_DAYS = 365
# First of each month, all under EPSS model v3. EPSS published no file on 2024-12-01 (neither the
# archive nor the API has one), so the next day is used.
FOLLOW_UP = [f"2024-{m:02}-01" for m in range(3, 12)] + ["2024-12-02", "2025-01-01", "2025-02-01"]
LABELS = ("L1", "L2", "L3")


@dataclass(slots=True)
class Item:
    """One finding in one repo, with the rebuilt Finding and its labels."""

    repo: str
    finding: Finding
    cves: tuple[str, ...]
    published: str
    known: bool  # advisory published on or before as_of
    labels: dict[str, bool] = field(default_factory=dict)

    @property
    def key(self) -> str:
        d = self.finding.dependency
        return f"{self.repo}|{d.name}=={d.version}|{self.finding.advisory.id}"


def _finding(row: dict[str, Any], label: str | None) -> Finding:
    severities: tuple[Severity, ...] = ()
    if row["cvss"] is not None:
        version = str(row["cvss_vector"])
        kind = (
            SeverityKind.CVSS_V4
            if version.startswith("CVSS:4")
            else SeverityKind.CVSS_V3
            if version.startswith("CVSS:3")
            else SeverityKind.CVSS_V2
        )
        severities = (Severity(kind, row["cvss_vector"], row["cvss"]),)
    elif label:
        severities = (Severity(SeverityKind.GHSA_LABEL, None, None, label),)
    cve = next((a for a in [row["id"], *row["aliases"]] if a.startswith("CVE-")), "")
    return Finding(
        Dependency(row["package"], row["version"], DepKind(row["dependency_kind"]), row["depth"]),
        Advisory(
            row["id"],
            tuple(row["aliases"]),
            row["package"],
            summary=row["summary"],
            severities=severities,
            symbols=tuple(VulnerableSymbol(s) for s in row["symbols"]),
        ),
        epss=EpssScore(cve, row["epss"], row["epss_percentile"], row["epss_date"])
        if row["epss"] is not None
        else None,
        kev=KevEntry(cve, "", "", "", row["kev_date_added"], "", "") if row["kev"] else None,
        reachability=ReachabilityResult(
            Reachability(row["reachability"]),
            row["reachability_paths"],
            [(p, n) for p, n in row["reachability_sites"]],
            row["reachability_caveats"],
        ),
    )


def load_report(path: Path) -> list[Item]:
    """The findings of one `vulnrank scan -f json` report, without labels."""
    data = json.loads(path.read_text(encoding="utf-8"))
    return [
        Item("project", _finding(row, row.get("severity_label")), (), "", True)
        for row in data["findings"]
    ]


def load_items(scenario: str = "lagged") -> tuple[list[Item], dict[str, str]]:
    """Every finding of every evaluated repo, labelled, and {repo: as_of}."""
    items: list[Item] = []
    as_of: dict[str, str] = {}
    for path in sorted(SCENARIOS[scenario].glob("*.json")):
        data = json.loads(path.read_text(encoding="utf-8"))
        repo, cutoff = data["repo"]["name"], data["repo"]["as_of"]
        as_of[repo] = cutoff
        for row in data["vulnrank"]["findings"]:
            cves = tuple(a for a in [row["id"], *row["aliases"]] if a.startswith("CVE-"))
            published = (row["published"] or "")[:10]
            label = row.get("severity_label")
            items.append(Item(repo, _finding(row, label), cves, published, published <= cutoff))
    _label(items, as_of)
    return items, as_of


def _label(items: list[Item], as_of: dict[str, str]) -> None:
    wanted = {c for i in items for c in i.cves}
    snapshots = {day: read_csv_scores(csv_path(EPSS_DIR, day), wanted) for day in FOLLOW_UP}
    (kev_file,) = KEV_DIR.glob("kev_*.json")
    kev = parse_feed(json.loads(kev_file.read_text(encoding="utf-8")))
    for item in items:
        start = as_of[item.repo]
        end = (date.fromisoformat(start) + timedelta(days=FOLLOW_UP_DAYS)).isoformat()
        later = [
            scores[c].epss
            for day, scores in snapshots.items()
            if start < day <= end
            for c in item.cves
            if c in scores
        ]
        before = item.finding.epss.epss if item.finding.epss else 0.0
        high_later = max(later, default=0.0) >= THRESHOLD
        item.labels = {
            "L1": any(c in kev and kev[c].date_added > start for c in item.cves),
            "L2": high_later and before < THRESHOLD,
            "L3": high_later,
        }
