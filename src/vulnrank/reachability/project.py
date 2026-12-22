"""Index the scanned project: files, module names, parsed ASTs, entry points. PLUMBING.

This module only finds and parses files. It makes no decisions about reachability.
"""

from __future__ import annotations

import ast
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


def _source_roots(root: Path) -> list[Path]:
    """`src/` layout if present, else the project root."""
    src = root / "src"
    return [src] if src.is_dir() else [root]


def module_name_for(path: Path, source_root: Path) -> str:
    rel = path.relative_to(source_root).with_suffix("")
    parts = list(rel.parts)
    if parts and parts[-1] == "__init__":
        parts = parts[:-1]
    return ".".join(parts)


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
    for src_root in _source_roots(root):
        for path in iter_python_files(src_root):
            name = module_name_for(path, src_root)
            if not name:
                continue
            is_test = any(
                p in ("tests", "test") for p in path.relative_to(src_root).parts
            ) or path.name.startswith("test_")
            if is_test and not include_tests:
                continue
            source = path.read_text(encoding="utf-8", errors="replace")
            try:
                tree: ast.Module | None = ast.parse(source, filename=str(path))
                err = None
            except SyntaxError as exc:  # Python 2 files in old repos, templates named .py, ...
                tree, err = None, f"{exc.msg} (line {exc.lineno})"
            index.modules[name] = ProjectModule(
                name, path, path.name == "__init__.py", source, tree, err
            )
            if is_test:
                index.test_modules.add(name)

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
    index.entry_points = sorted(set(index.entry_points))
    return index
