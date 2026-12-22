"""Dependency discovery: pick the most precise source available in a project. PLUMBING.

Preference order (most to least precise):
  1. uv.lock        -- exact versions + full graph
  2. poetry.lock    -- exact versions + full graph (direct deps from pyproject.toml)
  3. requirements*.txt -- exact versions if pinned; graph only if pip-compile "# via" comments
  4. pyproject.toml alone -- ranges only; nothing can be audited, we warn and stop
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from vulnrank.deps.graph import annotate, bfs_depths
from vulnrank.deps.poetry_lock import parse_poetry_lock
from vulnrank.deps.pyproject import PyprojectInfo, parse_pyproject
from vulnrank.deps.requirements import parse_requirements
from vulnrank.deps.uv_lock import parse_uv_lock
from vulnrank.models import Dependency, DepKind

__all__ = ["DiscoveryResult", "discover_dependencies"]


@dataclass(slots=True)
class DiscoveryResult:
    dependencies: list[Dependency] = field(default_factory=list)
    source: str = "none"
    warnings: list[str] = field(default_factory=list)
    pyproject: PyprojectInfo | None = None


def _requirements_files(root: Path) -> list[Path]:
    files = sorted(root.glob("requirements*.txt"))
    # Prefer the runtime file; dev/test files are audited only if nothing else exists.
    runtime = [f for f in files if not any(t in f.name for t in ("dev", "test", "doc", "lint"))]
    return runtime or files


def discover_dependencies(root: Path, include_dev: bool = False) -> DiscoveryResult:
    root = Path(root)
    result = DiscoveryResult()
    pyproject = root / "pyproject.toml"
    if pyproject.exists():
        result.pyproject = parse_pyproject(pyproject)

    if (root / "uv.lock").exists():
        result.dependencies = parse_uv_lock(root / "uv.lock", include_dev=include_dev)
        result.source = "uv.lock"
        return result
    if (root / "poetry.lock").exists():
        result.dependencies = parse_poetry_lock(
            root / "poetry.lock", pyproject if pyproject.exists() else None, include_dev
        )
        result.source = "poetry.lock"
        return result

    req_files = _requirements_files(root)
    if req_files:
        deps: dict[str, Dependency] = {}
        for f in req_files:
            parsed = parse_requirements(f)
            result.warnings.extend(parsed.warnings)
            for d in parsed.dependencies:
                deps.setdefault(d.key, d)
        found = list(deps.values())
        # If pyproject names the direct deps, use it to label the flat requirements list.
        if result.pyproject and result.pyproject.direct:
            depths = bfs_depths(sorted(result.pyproject.direct), {})
            labelled = annotate(found, depths)
            found = [
                d
                if d.depth > 0 or d.kind is not DepKind.UNKNOWN
                else Dependency(
                    d.name, d.version, DepKind.TRANSITIVE, 2, d.via, d.source_file, d.import_names
                )
                for d in labelled
            ]
        result.dependencies = found
        result.source = ", ".join(f.name for f in req_files)
        return result

    if result.pyproject:
        result.source = "pyproject.toml"
        result.warnings.append(
            "Only pyproject.toml found: it lists version ranges, not installed versions. "
            "Lock the project (uv lock / poetry lock / pip-compile) and re-run."
        )
    else:
        result.warnings.append(f"No dependency files found in {root}")
    return result
