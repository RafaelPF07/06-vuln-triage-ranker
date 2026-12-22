"""Index the scanned project: files, module names, parsed ASTs, entry points. PLUMBING.

This module only finds and parses files. It makes no decisions about reachability.
"""

from __future__ import annotations

import ast
import configparser
import re
import warnings
from dataclasses import dataclass, field
from pathlib import Path

from vulnrank.deps.pyproject import parse_pyproject
from vulnrank.files import is_inside

DEFAULT_EXCLUDES = (
    ".venv", "venv", "env", ".git", ".tox", ".nox", "node_modules", "build", "dist",
    "site-packages", "__pycache__", ".mypy_cache", ".pytest_cache", ".ruff_cache",
)  # fmt: skip
# Usually build output or an environment, but also legal package names: with an __init__.py they
# are the project's own code, and skipping them would hide imports.
_MAYBE_PACKAGE = {"build", "dist", "env", "venv"}
# Limits for hostile or generated files. Such a file is not dropped: its import lines still count.
MAX_SOURCE_BYTES = 5_000_000
MAX_AST_DEPTH = 250  # the visitors recurse about three Python frames per level
# "name = package.module:function", as written in setup.py and setup.cfg.
_SCRIPT = re.compile(r"^\s*[\w.-]+\s*=\s*([\w.]+:[\w.]+)", re.MULTILINE)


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
    """ast.parse without printing the scanned code's own SyntaxWarnings ("\\s" in a string).

    Raises ValueError for code nested too deeply to walk, however it is laid out.
    """
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", SyntaxWarning)
        tree = ast.parse(source)
    level: list[ast.AST] = [tree]
    for _ in range(MAX_AST_DEPTH):
        level = [child for node in level for child in ast.iter_child_nodes(node)]
        if not level:
            return tree
    raise ValueError(f"nested more than {MAX_AST_DEPTH} levels deep")


def _read_module(path: Path) -> tuple[str, ast.Module | None, str | None]:
    """(source, tree, why there is no tree)."""
    with path.open("rb") as fh:
        data = fh.read(MAX_SOURCE_BYTES + 1)
    source = data[:MAX_SOURCE_BYTES].decode("utf-8-sig", errors="replace")
    if len(data) > MAX_SOURCE_BYTES:
        return source, None, f"larger than {MAX_SOURCE_BYTES:,} bytes"
    try:
        return source, parse_quietly(source), None
    except (SyntaxError, ValueError, RecursionError, MemoryError) as exc:
        return source, None, str(exc) or type(exc).__name__  # Python 2, templates named .py, ...


def _excluded(rel: Path, root: Path, excludes: tuple[str, ...]) -> bool:
    for i, part in enumerate(rel.parts[:-1], start=1):
        folder = root.joinpath(*rel.parts[:i])
        if part in excludes and not (part in _MAYBE_PACKAGE and (folder / "__init__.py").exists()):
            return True
    return False


def iter_python_files(root: Path, excludes: tuple[str, ...] = DEFAULT_EXCLUDES) -> list[Path]:
    out: list[Path] = []
    for p in sorted(root.rglob("*.py")):
        if _excluded(p.relative_to(root), root, excludes):
            continue
        if p.is_file() and is_inside(p, root):  # a symlink may point anywhere
            out.append(p)
    return out


def _has_main_guard(tree: ast.Module) -> bool:
    """True for a top-level `if` that tests __name__ against "__main__", in either order."""
    for node in tree.body:
        if isinstance(node, ast.If):
            inside = list(ast.walk(node.test))
            if any(isinstance(n, ast.Name) and n.id == "__name__" for n in inside) and any(
                isinstance(n, ast.Constant) and n.value == "__main__" for n in inside
            ):
                return True
    return False


def _declared_entry_points(root: Path) -> list[str]:
    """Scripts and plugins declared in pyproject.toml, setup.cfg and setup.py, as dotted names.

    setup.py is only parsed. Every string in it that looks like "name = module:function" counts;
    an entry point built at run time is missed.
    """
    targets: list[str] = []
    if (root / "pyproject.toml").is_file():
        targets += parse_pyproject(root / "pyproject.toml").entry_points.values()
    if (root / "setup.cfg").is_file():
        config = configparser.ConfigParser(interpolation=None, strict=False)
        try:
            config.read_string((root / "setup.cfg").read_text(encoding="utf-8", errors="replace"))
            for value in dict(config["options.entry_points"]).values():
                targets += _SCRIPT.findall(value)
        except (configparser.Error, KeyError):
            pass  # no such section, or not a config file
    if (root / "setup.py").is_file():
        _, tree, _ = _read_module(root / "setup.py")
        for node in ast.walk(tree) if tree is not None else ():
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                targets += _SCRIPT.findall(node.value)
    # "module:function [extra]" -> "module.function"
    plain = (str(t).partition("[")[0].replace(" ", "") for t in targets)
    return [t.replace(":", ".") for t in plain if t]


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
        source, tree, err = _read_module(path)
        index.modules[name] = ProjectModule(
            name, path, path.name == "__init__.py", source, tree, err
        )
        if is_test:
            index.test_modules.add(name)
        if index.framework is None and (m := _FRAMEWORK.search(source)):
            index.framework = m.group(1)
    # Entry points: declared scripts, __main__.py modules, `if __name__ == "__main__":` blocks.
    index.entry_points += _declared_entry_points(root)
    for name, mod in index.modules.items():
        if name.endswith("__main__") or (mod.tree is not None and _has_main_guard(mod.tree)):
            index.entry_points.append(name)  # the module body itself is the entry point
    if index.framework:
        index.entry_points += [n for n in index.modules if n not in index.test_modules]
    index.entry_points = sorted(set(index.entry_points))
    return index
