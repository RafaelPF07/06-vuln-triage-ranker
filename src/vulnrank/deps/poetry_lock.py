"""poetry.lock parser. PLUMBING.

poetry.lock is TOML with one [[package]] table per locked distribution:

    [[package]]
    name = "flask"
    version = "2.0.1"
    optional = false
    [package.dependencies]
    Jinja2 = ">=3.0"
    click = {version = ">=7.1.2", markers = "..."}

The lockfile does not say which packages are direct, so we take the root's direct dependencies
from pyproject.toml ([tool.poetry.dependencies] or [project.dependencies]). Older lockfiles
(Poetry <1.5) also carry `category = "main" | "dev"`, which we use to drop dev packages when
pyproject.toml is missing.
"""

from __future__ import annotations

import tomllib
from pathlib import Path
from typing import Any

from vulnrank.deps.graph import annotate, bfs_depths
from vulnrank.deps.pyproject import parse_pyproject
from vulnrank.models import Dependency, normalise_name


def parse_poetry_lock(
    path: Path, pyproject: Path | None = None, include_dev: bool = False
) -> list[Dependency]:
    data = tomllib.loads(Path(path).read_text(encoding="utf-8"))
    packages: list[dict[str, Any]] = data.get("package", []) or []

    edges: dict[str, list[str]] = {}
    deps: list[Dependency] = []
    categories: dict[str, str] = {}
    for pkg in packages:
        name = normalise_name(pkg["name"])
        edges[name] = [normalise_name(n) for n in (pkg.get("dependencies", {}) or {})]
        categories[name] = pkg.get("category", "main")
        deps.append(Dependency(name=name, version=str(pkg["version"]), source_file=Path(path).name))

    if pyproject is None:
        candidate = Path(path).with_name("pyproject.toml")
        pyproject = candidate if candidate.exists() else None

    if pyproject is None:
        # No root information: keep everything, depth unknown.
        return [d for d in deps if include_dev or categories.get(d.key) != "dev"]

    info = parse_pyproject(pyproject)
    roots = set(info.direct) | (info.dev if include_dev else set())
    depths = bfs_depths(sorted(roots), edges)
    return [d for d in annotate(deps, depths) if d.depth > 0]
