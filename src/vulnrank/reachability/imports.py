"""Import resolution. CORE (written by Claude at Rafael's request, see ADR-007).

Goal: for one project module, list every name an import statement binds and what fully
qualified object that name refers to. Everything downstream (call graph, reachability) depends
on this being right. The code under analysis is only parsed, never imported or run.

    import yaml                      -> binds "yaml"        -> "yaml"
    import yaml as y                 -> binds "y"           -> "yaml"
    import os.path                   -> binds "os"          -> "os"  ("os.path" goes in `modules`)
    import PIL.ImageFont as IF       -> binds "IF"          -> "PIL.ImageFont"
    from yaml import load as ld      -> binds "ld"          -> "yaml.load"
    from . import config             -> in sampleapp/cli.py: "config" -> "sampleapp.config"
    from yaml import *               -> star import; the names are unknown statically
    import inside a function         -> binding belongs to that function's scope
    try: import a as j / except: import b as j   -> both bindings are kept
    importlib.import_module("x")     -> dynamic; a literal argument also gives a binding

Not visible statically (recorded or caveated, never guessed): imports built from variables,
plugin systems, `exec`/`eval`, `sys.modules` tricks.
"""

from __future__ import annotations

import ast
import re
import warnings
from dataclasses import dataclass, field

# Settings whose bare strings are module names the framework imports (Django).
_APP_LISTS = {"INSTALLED_APPS", "THIRD_PARTY_APPS", "DJANGO_APPS", "MIDDLEWARE", "EXTRA_APPS"}
_DOTTED = re.compile(r"^[A-Za-z_]\w*(\.[A-Za-z_]\w*)+$")
_WORD = re.compile(r"^[A-Za-z_]\w*$")
_TEXT_IMPORT = re.compile(
    r"^\s*(?:from\s+([A-Za-z_][\w.]*)\s+import\b|import\s+([A-Za-z_][\w., ]*))"
)


@dataclass(frozen=True, slots=True)
class ImportBinding:
    local_name: str  # the name bound in the scope, e.g. "y" for `import yaml as y`
    target: str  # what it refers to, fully qualified, e.g. "yaml" or "PIL.ImageFont"
    module: str  # project module containing the statement, e.g. "sampleapp.config"
    scope: str  # the module name for module level, else "mod.func" / "mod.Class.method"
    lineno: int


@dataclass(slots=True)
class ModuleImports:
    module: str
    bindings: list[ImportBinding] = field(default_factory=list)
    star_imports: list[tuple[str, int]] = field(default_factory=list)  # (target module, lineno)
    # Dynamic imports: (lineno, description). If the argument is a literal, also add a binding.
    dynamic: list[tuple[int, str]] = field(default_factory=list)
    # Full names from `import a.b.c`, whose binding only says "a": (full name, scope, lineno).
    modules: list[tuple[str, str, int]] = field(default_factory=list)
    # Dotted strings, and bare strings in app lists: a framework may import what they name.
    string_refs: list[tuple[str, int]] = field(default_factory=list)

    def imported_modules(self) -> set[str]:
        """Every fully qualified module or object this module imports (for NOT_IMPORTED checks)."""
        return (
            {b.target for b in self.bindings}
            | {target for target, _ in self.star_imports}
            | {name for name, _, _ in self.modules}
        )


def resolve_relative(module: str, is_package: bool, level: int, target: str | None) -> str:
    """Turn a relative import into an absolute dotted name.

    resolve_relative("sampleapp.cli", False, 1, "config")  == "sampleapp.config"
    resolve_relative("sampleapp", True, 1, "config")       == "sampleapp.config"
    resolve_relative("sampleapp.legacy.banner", False, 2, None) == "sampleapp"
    Raise ValueError if level climbs above the top-level package.
    """
    if level < 1:
        raise ValueError(f"relative import level must be >= 1, got {level}")
    parts = module.split(".")
    # Level 1 is the current package: a package's own name, or a module's name minus its last part.
    drop = level - 1 if is_package else level
    if drop >= len(parts):
        raise ValueError(f"level {level} climbs above the top-level package of {module!r}")
    base = parts[: len(parts) - drop]
    return ".".join([*base, target] if target else base)


class _ImportVisitor(ast.NodeVisitor):
    def __init__(self, module: str, is_package: bool) -> None:
        self.out = ModuleImports(module)
        self.is_package = is_package
        self.scope = [module]

    def _bind(self, local: str, target: str, lineno: int) -> None:
        scope = ".".join(self.scope)
        self.out.bindings.append(ImportBinding(local, target, self.out.module, scope, lineno))

    def _visit_scope(self, node: ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef) -> None:
        self.scope.append(node.name)
        self.generic_visit(node)
        self.scope.pop()

    visit_FunctionDef = _visit_scope
    visit_AsyncFunctionDef = _visit_scope
    visit_ClassDef = _visit_scope

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            if alias.asname:
                self._bind(alias.asname, alias.name, node.lineno)
            else:
                # `import a.b` binds only `a`.
                top = alias.name.partition(".")[0]
                self._bind(top, top, node.lineno)
            self.out.modules.append((alias.name, ".".join(self.scope), node.lineno))

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        if node.level:
            try:
                base = resolve_relative(self.out.module, self.is_package, node.level, node.module)
            except ValueError as exc:
                self.out.dynamic.append((node.lineno, f"relative import not resolved: {exc}"))
                return
        else:
            base = node.module or ""
        for alias in node.names:
            if alias.name == "*":
                self.out.star_imports.append((base, node.lineno))
            else:
                self._bind(alias.asname or alias.name, f"{base}.{alias.name}", node.lineno)

    def visit_Call(self, node: ast.Call) -> None:
        func = node.func
        name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")
        if name in ("import_module", "__import__"):
            self._dynamic(node.args[0] if node.args else None, node.lineno)
        self.generic_visit(node)

    def _dynamic(self, arg: ast.expr | None, lineno: int) -> None:
        if not (isinstance(arg, ast.Constant) and isinstance(arg.value, str)):
            shown = ast.unparse(arg) if arg is not None else ""
            self.out.dynamic.append((lineno, f"dynamic import of computed name {shown}"))
            return
        target = arg.value
        self.out.dynamic.append((lineno, f"dynamic import of literal {target!r}"))
        if target.startswith("."):
            level = len(target) - len(target.lstrip("."))
            rest = target.lstrip(".") or None
            try:
                target = resolve_relative(self.out.module, self.is_package, level, rest)
            except ValueError:
                return
        # The call's result has no name we track, so the binding uses the full name.
        self._bind(target, target, lineno)

    def visit_Constant(self, node: ast.Constant) -> None:
        if isinstance(node.value, str) and len(node.value) < 200 and _DOTTED.match(node.value):
            self.out.string_refs.append((node.value, node.lineno))

    def _visit_assign(self, node: ast.Assign | ast.AugAssign | ast.AnnAssign) -> None:
        targets = node.targets if isinstance(node, ast.Assign) else [node.target]
        if node.value and any(isinstance(t, ast.Name) and t.id in _APP_LISTS for t in targets):
            for sub in ast.walk(node.value):
                if (
                    isinstance(sub, ast.Constant)
                    and isinstance(sub.value, str)
                    and _WORD.match(sub.value)
                ):
                    self.out.string_refs.append((sub.value, sub.lineno))
        self.generic_visit(node)

    visit_Assign = _visit_assign
    visit_AugAssign = _visit_assign
    visit_AnnAssign = _visit_assign


def collect_imports(source: str, module: str, is_package: bool = False) -> ModuleImports:
    """Parse `source` and return every import binding in every scope of `module`.

    Raises SyntaxError if the source does not parse; use `collect_imports_text` for that case.
    """
    visitor = _ImportVisitor(module, is_package)
    with warnings.catch_warnings():  # the scanned code's own warnings are not our user's problem
        warnings.simplefilter("ignore", SyntaxWarning)
        tree = ast.parse(source)
    visitor.visit(tree)
    return visitor.out


def collect_imports_text(source: str, module: str) -> ModuleImports:
    """Line-based fallback for files `ast` cannot parse (Python 2, templates named .py).

    It only answers "does this file import package X?", so a broken file cannot silently turn a
    used package into "not imported". Relative imports are ignored.
    """
    out = ModuleImports(module)
    for lineno, line in enumerate(source.splitlines(), start=1):
        m = _TEXT_IMPORT.match(line)
        if not m:
            continue
        listed = [m.group(1)] if m.group(1) else m.group(2).split(",")
        for name in (part.split()[0] for part in listed if part.strip()):
            top = name.partition(".")[0]
            out.bindings.append(ImportBinding(top, name, module, module, lineno))
    return out
