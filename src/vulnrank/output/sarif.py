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
in relatedLocations so reviewers can see why it ranked high. GitHub resolves paths from the root
of the repository, so they get a prefix when only a subfolder was scanned.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import quote

from vulnrank.files import read_text
from vulnrank.models import Reachability, Report, ScoredFinding
from vulnrank.output import clean, fix_hint

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
INFORMATION_URI = "https://github.com/"  # replace with the repo URL once published


def _level(sf: ScoredFinding) -> str:
    f = sf.finding
    if f.kev is not None or f.reachability.status.value == "reachable":
        return "error"
    if (f.cvss_score or 0) >= 7.0 or (f.epss and f.epss.percentile >= 0.9):
        return "warning"
    return "note"


def repository_root(path: Path) -> Path | None:
    """The closest folder at or above path that contains .git."""
    path = Path(path).resolve()
    return next((p for p in (path, *path.parents) if (p / ".git").exists()), None)


def _plain(text: str, limit: int = 0) -> str:
    """SARIF plain text. "[label](target)" would be a link there, so the two parts are split."""
    text = clean(text, keep_lines=True).replace("](", "] (")
    return text[:limit] if limit else text


def find_pin_line(
    project_root: Path | None, source_file: str | None, package: str, version: str = ""
) -> int:
    """1-based line that pins the package in its dependency file, or 1 if not found.

    In a lock file only `name = "..."` counts: other packages list it as a dependency. If the
    package is pinned more than once, the pin with this version wins.
    """
    if not project_root or not source_file:
        return 1
    path = Path(project_root) / source_file
    try:
        lines = read_text(path).splitlines()
    except OSError:
        return 1
    name = "[-_.]+".join(re.escape(part) for part in re.split(r"[-_.]+", package))
    lock = path.suffix == ".lock"
    pattern = rf'^name\s*=\s*"{name}"' if lock else rf"^\s*{name}(?=[\s=<>!~\[;]|$)"
    pins = [i for i, ln in enumerate(lines, start=1) if re.search(pattern, ln, re.IGNORECASE)]
    # In a lock file the version is on the line after the name.
    same = [i for i in pins if version and version in " ".join(lines[i - 1 : i + lock])]
    return next(iter(same or pins), 1)


def render_sarif(
    report: Report, project_root: Path | None = None, repo_root: Path | None = None
) -> str:
    """Paths are relative to repo_root if given, else to the scanned project."""
    prefix = ""
    if project_root is not None and repo_root is not None:
        inner = Path(project_root).resolve().relative_to(Path(repo_root).resolve()).as_posix()
        prefix = "" if inner == "." else inner + "/"

    def uri_of(path: str) -> str:
        return quote(prefix + path)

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
                "shortDescription": {"text": _plain(adv.summary or rule_id, 1000)},
                "fullDescription": {"text": _plain(adv.details or adv.summary or rule_id, 4000)},
                "helpUri": f"https://osv.dev/vulnerability/{quote(rule_id, safe='')}",
                "help": {"text": f"Aliases: {', '.join(adv.aliases) or 'none'}. {fix_hint(sf)}."},
                "properties": {"tags": ["security", "dependency", *adv.cwe_ids][:20]},
            }
            if f.cvss_score is not None and f.cvss_score > 0:
                rule["properties"]["security-severity"] = f"{f.cvss_score:.1f}"
            rules[rule_id] = rule

        dep = f.dependency
        uri = uri_of(dep.source_file or "requirements.txt")
        line = find_pin_line(project_root, dep.source_file, dep.name, dep.version)
        msg = (
            f"#{sf.rank} {adv.id} in {dep.name}=={dep.version}: {adv.summary or 'vulnerability'}. "
            f"Fix: {fix_hint(sf)}.\n"
            + "".join(f"{line_}\n" for line_ in sf.context)
            + f"Priority score {sf.score:.3f}: {'; '.join(sf.explanation)}."
        )
        if f.reachability.caveats:
            msg += f"\nLimits of the analysis: {'; '.join(f.reachability.caveats)}."
        result: dict[str, Any] = {
            "ruleId": rule_id,
            "level": _level(sf),
            "message": {"text": _plain(msg)},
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
                    "artifactLocation": {"uri": uri_of(path)},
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
                # Without these a reader could take "no alerts" for "everything was checked".
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "toolExecutionNotifications": [
                            {"level": "warning", "message": {"text": _plain(w)}}
                            for w in report.warnings
                        ],
                    }
                ],
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2)
