"""uv.lock parser. PLUMBING.

uv.lock is TOML. Relevant shape (uv lockfile `version = 1`):

    [[package]]
    name = "myapp"
    version = "0.1.0"
    source = { editable = "." }          # or { virtual = "." } -- this is the project root
    dependencies = [{ name = "flask" }]
    [package.optional-dependencies]
    yaml = [{ name = "pyyaml" }]
    [package.dev-dependencies]
    dev = [{ name = "pytest" }]

    [[package]]
    name = "flask"
    version = "3.0.0"
    source = { registry = "https://pypi.org/simple" }
    dependencies = [{ name = "jinja2" }, { name = "werkzeug" }]

The format is documented as an implementation detail of uv and may change; we read only
`name`, `version`, `source`, `dependencies`, `optional-dependencies` and `dev-dependencies`.
Workspaces can have several root members; every package whose source is editable/virtual and
points inside the project is treated as a root.
"""

from __future__ import annotations

import tomllib
from pathlib import Path
from typing import Any

from vulnrank.deps.graph import annotate, bfs_depths
from vulnrank.models import Dependency, normalise_name


def _dep_names(entries: list[dict[str, Any]] | None) -> list[str]:
    return [normalise_name(e["name"]) for e in entries or [] if "name" in e]


def parse_uv_lock(path: Path, include_dev: bool = False) -> list[Dependency]:
    data = tomllib.loads(Path(path).read_text(encoding="utf-8"))
    packages: list[dict[str, Any]] = data.get("package", []) or []

    roots: list[str] = []
    root_names: set[str] = set()
    edges: dict[str, list[str]] = {}
    deps: list[Dependency] = []
    for pkg in packages:
        name = normalise_name(pkg["name"])
        src = pkg.get("source", {}) or {}
        children = _dep_names(pkg.get("dependencies"))
        for extra in (pkg.get("optional-dependencies", {}) or {}).values():
            children += _dep_names(extra)
        is_root = "editable" in src or "virtual" in src
        if is_root:
            root_names.add(name)
            roots.extend(children)
            if include_dev:
                for group in (pkg.get("dev-dependencies", {}) or {}).values():
                    roots.extend(_dep_names(group))
            continue
        edges[name] = children
        if "version" in pkg:
            deps.append(
                Dependency(name=name, version=str(pkg["version"]), source_file=Path(path).name)
            )

    # Workspace members depending on each other are roots, not dependencies.
    roots = [r for r in roots if r not in root_names]
    depths = bfs_depths(roots, edges)
    annotated = annotate(deps, depths)
    # Packages unreachable from the root (dev-only when include_dev=False) are dropped.
    return [d for d in annotated if d.depth > 0]
