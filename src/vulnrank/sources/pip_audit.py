"""pip-audit integration. PLUMBING.

Verified 2026-10-21 by running pip-audit 2.10.1:
  pip-audit -r requirements.txt -f json -s osv [--no-deps]
  -> {"dependencies": [{"name", "version", "vulns": [{"id", "fix_versions", "aliases",
                                                       "description"}]}], "fixes": [...]}
  Exit code 0 = no vulns, 1 = vulns found (or an error); stderr carries progress/warnings.
The README example shows a bare top-level list, so `parse_output` accepts both shapes.
Observed quirk: the same advisory ID can appear twice for one dependency; we de-duplicate.

pip-audit installs requirements into a temporary virtualenv to resolve them, which needs network
and can fail on packages without wheels for your Python version. The OSV collector in
pipeline.py does not need that, which is why pip-audit is optional.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from vulnrank.models import normalise_name


@dataclass(frozen=True, slots=True)
class PipAuditVuln:
    package: str
    version: str
    id: str
    aliases: tuple[str, ...]
    fix_versions: tuple[str, ...]
    description: str


def parse_output(payload: Any) -> list[PipAuditVuln]:
    deps = payload.get("dependencies", []) if isinstance(payload, dict) else payload
    out: list[PipAuditVuln] = []
    seen: set[tuple[str, str, str]] = set()
    for dep in deps or []:
        if "skip_reason" in dep:  # pip-audit marks packages it could not audit
            continue
        name = normalise_name(dep["name"])
        for v in dep.get("vulns", []) or []:
            key = (name, dep["version"], v["id"])
            if key in seen:
                continue
            seen.add(key)
            out.append(
                PipAuditVuln(
                    package=name,
                    version=dep["version"],
                    id=v["id"],
                    aliases=tuple(v.get("aliases", []) or []),
                    fix_versions=tuple(v.get("fix_versions", []) or []),
                    description=v.get("description", "") or "",
                )
            )
    return out


def skipped(payload: Any) -> list[tuple[str, str]]:
    """(package, reason) for every dependency pip-audit could not check."""
    deps = payload.get("dependencies", []) if isinstance(payload, dict) else payload
    return [(d["name"], d["skip_reason"]) for d in deps or [] if "skip_reason" in d]


def pip_audit_available() -> bool:
    return shutil.which("pip-audit") is not None


def run_pip_audit(requirements: Path, no_deps: bool = False, timeout: int = 600) -> Any:
    """Run pip-audit on a requirements file and return its parsed JSON."""
    exe = shutil.which("pip-audit")
    if exe is None:
        raise FileNotFoundError(
            "pip-audit not found. Install with `uv sync --extra audit` or `uv tool install pip-audit`."
        )
    cmd = [exe, "-r", str(requirements), "-f", "json", "-s", "osv", "--progress-spinner", "off"]
    if no_deps:
        cmd.append("--no-deps")
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
    if proc.returncode not in (0, 1) or not proc.stdout.strip():
        raise RuntimeError(f"pip-audit failed ({proc.returncode}): {proc.stderr.strip()[-2000:]}")
    return json.loads(proc.stdout)
