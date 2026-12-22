"""Dependency discovery: pick the most precise source available in a project. PLUMBING.

Preference order (most to least precise):
  1. uv.lock        -- exact versions + full graph
  2. poetry.lock    -- exact versions + full graph (direct deps from pyproject.toml)
  3. requirements*.txt -- exact versions if pinned; graph only if pip-compile "# via" comments
  4. pyproject.toml alone -- ranges only; nothing can be audited, we warn and stop
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path

from vulnrank.deps.graph import annotate, bfs_depths
from vulnrank.deps.poetry_lock import parse_poetry_lock
from vulnrank.deps.pyproject import PyprojectInfo, parse_pyproject
from vulnrank.deps.requirements import parse_requirements
from vulnrank.deps.uv_lock import parse_uv_lock
from vulnrank.files import InputError, is_inside
from vulnrank.models import Dependency, DepKind

__all__ = ["DiscoveryResult", "discover_dependencies"]


@dataclass(slots=True)
class DiscoveryResult:
    dependencies: list[Dependency] = field(default_factory=list)
    source: str = "none"
    warnings: list[str] = field(default_factory=list)
    pyproject: PyprojectInfo | None = None


# Whole words of a file name: "requirements-latest.txt" and "requirements-docker.txt" are runtime.
_DEV_WORDS = {
    "dev", "devel", "develop", "development", "test", "tests", "testing", "doc", "docs", "lint",
    "linting",
}  # fmt: skip


def _requirements_files(root: Path) -> tuple[list[Path], list[Path]]:
    """(files to read, files left out). Dev and test files are read only if nothing else exists."""
    files = [f for f in sorted(root.glob("requirements*.txt")) if is_inside(f, root)]
    dev = [f for f in files if _DEV_WORDS & set(re.split(r"[^a-z]+", f.name.lower()))]
    runtime = [f for f in files if f not in dev]
    return (runtime, dev) if runtime else (files, [])


def _unique(deps: Iterable[Dependency]) -> list[Dependency]:
    """One entry per name and version. Two pins with different markers are two candidates."""
    out: dict[tuple[str, str], Dependency] = {}
    for d in deps:
        out.setdefault((d.key, d.version), d)
    return list(out.values())


def _parse_file(root: Path, deps_file: Path) -> DiscoveryResult:
    """Dependencies of one requirements-style file the user pointed at (path relative to root)."""
    path = root / deps_file
    if not path.is_file() or not is_inside(path, root):
        raise InputError(f"{deps_file} is not a file inside {root}")
    parsed = parse_requirements(path, root)
    return DiscoveryResult(
        _unique(parsed.dependencies), Path(deps_file).as_posix(), parsed.warnings
    )


def discover_dependencies(
    root: Path, include_dev: bool = False, deps_file: Path | None = None
) -> DiscoveryResult:
    """Raises InputError if a dependency file exists but cannot be understood."""
    try:
        return _discover(Path(root), include_dev, deps_file)
    except InputError:
        raise
    except (AttributeError, KeyError, TypeError, ValueError) as exc:
        # Valid TOML of the wrong shape, such as `package = "x"`.
        detail = f"{type(exc).__name__}: {exc}"
        raise InputError(f"a dependency file in {root} has an unexpected shape ({detail})") from exc


def _discover(root: Path, include_dev: bool, deps_file: Path | None) -> DiscoveryResult:
    def usable(name: str) -> bool:
        return (root / name).is_file() and is_inside(root / name, root)

    if deps_file is not None:
        return _parse_file(root, deps_file)
    result = DiscoveryResult()
    pyproject = root / "pyproject.toml"
    if usable("pyproject.toml"):
        result.pyproject = parse_pyproject(pyproject)

    if usable("uv.lock"):
        result.dependencies = parse_uv_lock(root / "uv.lock", include_dev=include_dev)
        result.source = "uv.lock"
        return result
    if usable("poetry.lock"):
        result.dependencies = parse_poetry_lock(
            root / "poetry.lock", pyproject if result.pyproject else None, include_dev
        )
        result.source = "poetry.lock"
        return result

    req_files, left_out = _requirements_files(root)
    if req_files:
        found = []
        for f in req_files:
            parsed = parse_requirements(f, root)
            result.warnings.extend(parsed.warnings)
            found += parsed.dependencies
        found = _unique(found)
        if left_out:
            names = ", ".join(f.name for f in left_out)
            result.warnings.append(f"development requirements not checked: {names}")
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
