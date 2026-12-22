"""SARIF 2.1.0 output for GitHub code scanning. PLUMBING.

Verified 2026-10-21 against GitHub's "SARIF support for code scanning" docs:
  * only version 2.1.0 is accepted; $schema example https://json.schemastore.org/sarif-2.1.0.json
  * rules[].properties["security-severity"] is a string "0.1".."10.0": >9.0 critical,
    7.0-8.9 high, 4.0-6.9 medium, 0.1-3.9 low; it marks results as security results
  * partialFingerprints: GitHub only uses primaryLocationLineHash; upload-sarif computes it
    when missing. We add our own stable key as well (harmless, useful for other consumers).
  * limits: 25,000 results per run (top 5,000 shown), 10 MB gzipped file
Upload with github/codeql-action/upload-sarif@v4 and `permissions: security-events: write`.

Location choice: the line in the dependency file (requirements.txt / uv.lock / poetry.lock)
that pins the vulnerable package, because that is where the fix goes. Reachable call sites go
in relatedLocations so reviewers can see why it ranked high.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

from vulnrank.models import Reachability, Report, ScoredFinding
from vulnrank.output import fix_hint

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
INFORMATION_URI = "https://github.com/"  # replace with the repo URL once published


def _level(sf: ScoredFinding) -> str:
    f = sf.finding
    if f.kev is not None or f.reachability.status.value == "reachable":
        return "error"
    if (f.cvss_score or 0) >= 7.0 or (f.epss and f.epss.percentile >= 0.9):
        return "warning"
    return "note"


def find_pin_line(project_root: Path | None, source_file: str | None, package: str) -> int:
    """1-based line of the package in its dependency file, or 1 if not found."""
    if not project_root or not source_file:
        return 1
    path = Path(project_root) / source_file
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return 1
    pat = re.compile(rf'^\s*(name\s*=\s*")?{re.escape(package)}(["\s=<>!~\[;]|$)', re.IGNORECASE)
    alt = package.replace("-", "[-_.]")
    pat2 = re.compile(rf'^\s*(name\s*=\s*")?{alt}(["\s=<>!~\[;]|$)', re.IGNORECASE)
    for i, line in enumerate(lines, start=1):
        if pat.search(line) or pat2.search(line):
            return i
    return 1


def render_sarif(report: Report, project_root: Path | None = None) -> str:
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    for sf in report.findings:
        f = sf.finding
        adv = f.advisory
        rule_id = adv.id
        if rule_id not in rules:
            rule: dict[str, Any] = {
                "id": rule_id,
                "name": re.sub(r"[^A-Za-z0-9]", "", f"Vuln{adv.package.title()}") or "Vuln",
                "shortDescription": {"text": (adv.summary or rule_id)[:1000]},
                "fullDescription": {"text": (adv.details or adv.summary or rule_id)[:4000]},
                "helpUri": f"https://osv.dev/vulnerability/{rule_id}",
                "help": {"text": f"Aliases: {', '.join(adv.aliases) or 'none'}. {fix_hint(sf)}."},
                "properties": {"tags": ["security", "dependency", *adv.cwe_ids][:20]},
            }
            if f.cvss_score is not None and f.cvss_score > 0:
                rule["properties"]["security-severity"] = f"{f.cvss_score:.1f}"
            rules[rule_id] = rule

        dep = f.dependency
        uri = dep.source_file or "requirements.txt"
        line = find_pin_line(project_root, dep.source_file, dep.name)
        msg = (
            f"#{sf.rank} {adv.id} in {dep.name}=={dep.version}: {adv.summary or 'vulnerability'}. "
            f"Priority score {sf.score:.3f}. "
            + "; ".join(sf.explanation)
            + f". Fix: {fix_hint(sf)}."
        )
        result: dict[str, Any] = {
            "ruleId": rule_id,
            "level": _level(sf),
            "message": {"text": msg},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": uri},
                        "region": {"startLine": line},
                    }
                }
            ],
            "partialFingerprints": {
                "vulnrank/v1": hashlib.sha256(f"{dep.key}|{adv.id}".encode()).hexdigest()
            },
            "properties": {
                "rank": sf.rank,
                "score": sf.score,
                "kev": f.kev is not None,
                "epss": f.epss.epss if f.epss else None,
                "reachability": f.reachability.status.value,
            },
        }
        site_text = (
            "vulnerable symbol used here"
            if f.reachability.status is Reachability.REACHABLE
            else "package used here"
        )
        related = [
            {
                "id": i,
                "physicalLocation": {
                    "artifactLocation": {"uri": path},
                    "region": {"startLine": max(1, ln)},
                },
                "message": {"text": site_text},
            }
            for i, (path, ln) in enumerate(f.reachability.sites[:10])
        ]
        if related:
            result["relatedLocations"] = related
        results.append(result)

    sarif = {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "vulnrank",
                        "version": report.tool_version,
                        "semanticVersion": report.tool_version,
                        "informationUri": INFORMATION_URI,
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2)
