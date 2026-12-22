"""Index the scanned project: files, module names, parsed ASTs, entry points. PLUMBING.

This module only finds and parses files. It makes no decisions about reachability.
"""

from __future__ import annotations

import ast
import re
import warnings
from dataclasses import dataclass, field
from pathlib import Path

from vulnrank.deps.pyproject import parse_pyproject

DEFAULT_EXCLUDES = (
    ".venv", "venv", "env", ".git", ".tox", ".nox", "node_modules", "build", "dist",
    "site-packages", "__pycache__", ".mypy_cache", ".pytest_cache", ".ruff_cache",
)  # fmt: skip


@dataclass(slots=True)
class ProjectModule:
    name: str  # dotted module name, e.g. "sampleapp.config"
    path: Path
    is_package: bool  # True for __init__.py
    source: str
    tree: ast.Module | None  # None if the file failed to parse
    parse_error: str | None = None


@dataclass(slots=True)
class ProjectIndex:
    root: Path
    modules: dict[str, ProjectModule] = field(default_factory=dict)
    entry_points: list[str] = field(default_factory=list)  # qualified function or module names
    test_modules: set[str] = field(default_factory=set)
    framework: str | None = None  # web or task framework that loads modules by itself, if any


# These load project code by name (settings strings, autodiscovery), so "nothing calls this
# module" is no evidence that it does not run. See ADR-005.
_FRAMEWORK = re.compile(
    r"^\s*(?:from|import)\s+(django|flask|fastapi|starlette|celery|aiohttp|tornado|falcon|bottle|"
    r"sanic|quart|pyramid|litestar|airflow|scrapy)\b",
    re.MULTILINE,
)


def _import_root(path: Path, root: Path) -> Path:
    """The directory Python would import this file from.

    For a file inside a package it is the parent of the topmost directory with an __init__.py
    (netbox/dcim/models.py is imported as `dcim.models` because netbox/ has no __init__.py).
    Otherwise it is `src/` if the file is below it, else the project root.
    """
    top = path.parent
    while top != root and (top / "__init__.py").exists():
        top = top.parent
    if top != path.parent:
        return top
    src = root / "src"
    return src if src in path.parents else root


def module_name_for(path: Path, source_root: Path) -> str:
    rel = path.relative_to(source_root).with_suffix("")
    parts = list(rel.parts)
    if parts and parts[-1] == "__init__":
        parts = parts[:-1]
    return ".".join(parts)


def parse_quietly(source: str) -> ast.Module:
    """ast.parse without printing the scanned code's own SyntaxWarnings ("\\s" in a string)."""
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", SyntaxWarning)
        return ast.parse(source)


def iter_python_files(root: Path, excludes: tuple[str, ...] = DEFAULT_EXCLUDES) -> list[Path]:
    out: list[Path] = []
    for p in sorted(root.rglob("*.py")):
        if any(part in excludes for part in p.relative_to(root).parts):
            continue
        out.append(p)
    return out


def _has_main_guard(tree: ast.Module) -> bool:
    for node in tree.body:
        if isinstance(node, ast.If):
            t = node.test
            if (
                isinstance(t, ast.Compare)
                and isinstance(t.left, ast.Name)
                and t.left.id == "__name__"
                and any(
                    isinstance(c, ast.Constant) and c.value == "__main__" for c in t.comparators
                )
            ):
                return True
    return False


def index_project(root: Path, include_tests: bool = False) -> ProjectIndex:
    root = Path(root)
    index = ProjectIndex(root=root)
    for path in iter_python_files(root):
        rel = path.relative_to(root)
        name = module_name_for(path, _import_root(path, root))
        if name in index.modules:  # two packages with one name in a monorepo: keep both
            name = module_name_for(path, root)
        if not name or name in index.modules:
            continue
        is_test = any(p in ("tests", "test") for p in rel.parts) or path.name.startswith("test_")
        if is_test and not include_tests:
            continue
        source = path.read_text(encoding="utf-8-sig", errors="replace")
        try:
            tree: ast.Module | None = parse_quietly(source)
            err = None
        except (SyntaxError, ValueError) as exc:  # Python 2 files, templates named .py, ...
            tree, err = None, str(exc)
        index.modules[name] = ProjectModule(
            name, path, path.name == "__init__.py", source, tree, err
        )
        if is_test:
            index.test_modules.add(name)
        if index.framework is None and (m := _FRAMEWORK.search(source)):
            index.framework = m.group(1)
    # Entry points: console scripts, __main__.py modules, `if __name__ == "__main__":` blocks.
    pyproject = root / "pyproject.toml"
    if pyproject.exists():
        for target in parse_pyproject(pyproject).entry_points.values():
            target_mod, _, func = target.partition(":")
            index.entry_points.append(
                f"{target_mod.strip()}.{func.strip()}" if func else target_mod.strip()
            )
    for name, mod in index.modules.items():
        if name.endswith("__main__") or (mod.tree is not None and _has_main_guard(mod.tree)):
            index.entry_points.append(name)  # the module body itself is the entry point
    if index.framework:
        index.entry_points += [n for n in index.modules if n not in index.test_modules]
    index.entry_points = sorted(set(index.entry_points))
    return index
