"""Import resolution. CORE -- Rafael writes this. Claude: explain, review, test; do not implement.

Goal: for one project module, list every name an import statement binds and what fully
qualified object that name refers to. Everything downstream (call graph, reachability) depends
on this being right, so it gets the most tests.

Cases you must handle (each has a test in tests/test_imports.py):

    import yaml                       -> binds "yaml"        -> "yaml"
    import yaml as y                  -> binds "y"           -> "yaml"
    import os.path                    -> binds "os"          -> "os"   (!) and makes "os.path" usable
    import PIL.ImageFont as IF        -> binds "IF"          -> "PIL.ImageFont"
    from yaml import load             -> binds "load"        -> "yaml.load"
    from yaml import load as ld       -> binds "ld"          -> "yaml.load"
    from PIL import ImageFont         -> binds "ImageFont"   -> "PIL.ImageFont"
    from . import config              -> (in sampleapp/cli.py) binds "config" -> "sampleapp.config"
    from .config import load_config  -> binds "load_config" -> "sampleapp.config.load_config"
    from ..util import x              -> two levels up; the level count differs for __init__.py
    from yaml import *                -> record as a star import; you cannot know the names statically
    import inside a function          -> binding is local to that function's scope
    try: import ujson as json / except ImportError: import json   -> both bindings exist
    importlib.import_module("x"), __import__("x")  -> record as DYNAMIC; resolve only if the
                                                      argument is a string literal

Things static analysis cannot see (record, do not guess): imports built from variables,
plugin systems (entry_points, pkg_resources), `exec`/`eval`, `sys.modules` tricks,
`getattr(module, name)` with a non-literal name, and conditional imports where the condition
depends on runtime state (you will see both branches; treat both as possible).

Hints:
  * Use ast.walk or an ast.NodeVisitor that tracks the current function/class scope.
  * ast.ImportFrom has .module (may be None for `from . import x`), .names, .level.
  * Relative resolution: for a module "a.b.c" (not a package), level 1 means package "a.b";
    for "a.b" that IS a package (a/b/__init__.py), level 1 means "a.b" itself.
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True, slots=True)
class ImportBinding:
    local_name: str  # the name bound in the scope, e.g. "y" for `import yaml as y`
    target: str  # what it refers to, fully qualified, e.g. "yaml" or "PIL.ImageFont"
    module: str  # project module containing the statement, e.g. "sampleapp.config"
    scope: str  # qualified scope: the module name for module level, else "mod.func" / "mod.Class.method"
    lineno: int


@dataclass(slots=True)
class ModuleImports:
    module: str
    bindings: list[ImportBinding] = field(default_factory=list)
    star_imports: list[tuple[str, int]] = field(default_factory=list)  # (target module, lineno)
    # Dynamic imports: (lineno, description). If the argument is a literal, also add a binding.
    dynamic: list[tuple[int, str]] = field(default_factory=list)

    def imported_modules(self) -> set[str]:
        """Every top-level-qualified module/object this module imports (for NOT_IMPORTED checks)."""
        raise NotImplementedError(
            "Rafael: return {b.target for b in self.bindings} plus star-import targets. "
            "One line; written as a method so callers do not reach into the list."
        )


def resolve_relative(module: str, is_package: bool, level: int, target: str | None) -> str:
    """Turn a relative import into an absolute dotted name.

    resolve_relative("sampleapp.cli", False, 1, "config")  == "sampleapp.config"
    resolve_relative("sampleapp", True, 1, "config")       == "sampleapp.config"
    resolve_relative("sampleapp.legacy.banner", False, 2, None) == "sampleapp"
    Raise ValueError if level climbs above the top-level package.
    """
    raise NotImplementedError(
        "Rafael: split module on '.', drop the last part unless is_package, then drop "
        "(level - 1) more parts; append target if given. Write the failing tests first."
    )


def collect_imports(source: str, module: str, is_package: bool = False) -> ModuleImports:
    """Parse `source` and return every import binding in every scope of `module`.

    Must not import or execute the code under analysis -- only ast.parse it.
    """
    raise NotImplementedError(
        "Rafael: ast.parse(source), walk it with a scope-tracking NodeVisitor, handle "
        "ast.Import and ast.ImportFrom (use resolve_relative for level > 0), and detect "
        "importlib.import_module / __import__ calls as dynamic. See the module docstring table."
    )
