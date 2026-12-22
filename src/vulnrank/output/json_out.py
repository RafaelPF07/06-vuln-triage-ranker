"""Stable JSON report. PLUMBING. Bump SCHEMA_VERSION when a field changes meaning."""

from __future__ import annotations

import json
from typing import Any

from vulnrank.models import Report, SeverityKind

SCHEMA_VERSION = 1


def report_to_json_obj(report: Report) -> dict[str, Any]:
    findings = []
    for sf in report.findings:
        f = sf.finding
        findings.append(
            {
                "rank": sf.rank,
                "score": round(sf.score, 6),
                "id": f.advisory.id,
                "aliases": list(f.advisory.aliases),
                "summary": f.advisory.summary,
                "published": f.advisory.published,
                "package": f.dependency.name,
                "version": f.dependency.version,
                "dependency_kind": f.dependency.kind.value,
                "depth": f.dependency.depth,
                "via": list(f.dependency.via),
                "fixed_versions": list(f.advisory.fixed_versions),
                "upgrade_to": f.advisory.upgrade_to,
                "cvss": f.cvss_score,
                "cvss_vector": (b.vector if (b := f.advisory.best_cvss()) else None),
                "severity_label": next(
                    (s.label for s in f.advisory.severities if s.kind is SeverityKind.GHSA_LABEL),
                    None,
                ),
                "epss": f.epss.epss if f.epss else None,
                "epss_percentile": f.epss.percentile if f.epss else None,
                "epss_date": f.epss.date if f.epss else None,
                "kev": f.kev is not None,
                "kev_date_added": f.kev.date_added if f.kev else None,
                "reachability": f.reachability.status.value,
                "reachability_paths": f.reachability.paths,
                "reachability_sites": [list(s) for s in f.reachability.sites],
                "reachability_caveats": f.reachability.caveats,
                "symbols": [s.qualname for s in f.advisory.symbols],
                "components": sf.components,
                "explanation": sf.explanation,
                "context": sf.context,
            }
        )
    return {
        "schema_version": SCHEMA_VERSION,
        "tool": "vulnrank",
        "tool_version": report.tool_version,
        "project": report.project,
        "generated_at": report.generated_at,
        "ranking": report.ranking,
        "dependencies_scanned": report.dependencies_scanned,
        "warnings": report.warnings,
        "findings": findings,
    }


def render_json(report: Report) -> str:
    return json.dumps(report_to_json_obj(report), indent=2)
