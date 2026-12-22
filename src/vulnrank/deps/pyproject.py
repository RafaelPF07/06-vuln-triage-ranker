"""pyproject.toml reader: direct dependency names and entry points. PLUMBING.

pyproject.toml declares *ranges*, not installed versions, so on its own it cannot be audited.
We use it for two things:
  1. Which packages are direct dependencies (to label requirements.txt / poetry.lock entries).
  2. Entry points (scripts, gui-scripts, plugin entry points, and Poetry's versions of them),
     which the reachability analysis uses as call-graph roots.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from packaging.requirements import InvalidRequirement, Requirement

from vulnrank.files import load_toml
from vulnrank.models import normalise_name


@dataclass(slots=True)
class PyprojectInfo:
    name: str | None = None
    direct: set[str] = field(default_factory=set)  # runtime deps (incl. optional extras)
    dev: set[str] = field(default_factory=set)  # dependency-groups / poetry dev groups
    entry_points: dict[str, str] = field(default_factory=dict)  # name -> "module:func"


def _req_name(spec: str) -> str | None:
    try:
        return normalise_name(Requirement(spec).name)
    except InvalidRequirement:
        return None


def parse_pyproject(path: Path) -> PyprojectInfo:
    data = load_toml(path)
    info = PyprojectInfo()
    project = data.get("project", {}) or {}
    info.name = project.get("name")

    for spec in project.get("dependencies", []) or []:
        if n := _req_name(spec):
            info.direct.add(n)
    for specs in (project.get("optional-dependencies", {}) or {}).values():
        for spec in specs:
            if n := _req_name(spec):
                info.direct.add(n)
    for specs in (data.get("dependency-groups", {}) or {}).values():
        for spec in specs:
            if isinstance(spec, str) and (n := _req_name(spec)):
                info.dev.add(n)

    # Plugin entry points are called by other programs: from here, nothing calls them.
    plugins: dict[str, dict[str, str]] = dict(project.get("entry-points", {}) or {})
    poetry = (data.get("tool", {}) or {}).get("poetry", {}) or {}
    if poetry:
        info.name = info.name or poetry.get("name")
        for name in poetry.get("dependencies", {}) or {}:
            if name.lower() != "python":
                info.direct.add(normalise_name(name))
        for name in poetry.get("dev-dependencies", {}) or {}:
            info.dev.add(normalise_name(name))
        for group in (poetry.get("group", {}) or {}).values():
            for name in group.get("dependencies", {}) or {}:
                info.dev.add(normalise_name(name))
        plugins.update(poetry.get("plugins", {}) or {})
        info.entry_points.update(
            {
                k: v if isinstance(v, str) else v.get("reference", "")
                for k, v in (poetry.get("scripts", {}) or {}).items()
            }
        )

    for table in ("scripts", "gui-scripts"):
        info.entry_points.update(project.get(table, {}) or {})
    for group_name, table_ in plugins.items():
        info.entry_points.update({f"{group_name}:{k}": v for k, v in table_.items()})
    return info
