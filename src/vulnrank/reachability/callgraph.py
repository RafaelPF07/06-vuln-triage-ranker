"""Call graph construction. CORE -- Rafael writes this. Claude: explain, review, test; do not implement.

Nodes are qualified names:
  * project functions/methods: "sampleapp.config.load_config", "sampleapp.app.Server.start"
  * module bodies (code that runs at import time): "sampleapp.config" itself
  * external targets, kept as leaves: "yaml.load", "PIL.ImageFont.truetype"

Edges: caller -> callee, where callee is resolved through the caller's import bindings:
    import yaml as y; y.load(f)              -> edge to "yaml.load"
    from PIL import ImageFont; ImageFont.truetype(...)  -> edge to "PIL.ImageFont.truetype"
    from .config import load_config; load_config(p)    -> edge to "sampleapp.config.load_config"
    self.helper()  (inside class C)          -> edge to "mod.C.helper" (approximate: ignore subclasses)
    obj = Foo(); obj.bar()                   -> edge to "mod.Foo" (constructor) and, if you track
                                                simple local assignments, "mod.Foo.bar"

Design choices you must make and write down in docs/DECISIONS.md:
  1. Granularity: function-level (recommended) or module-level. Module-level is sound but
     coarse: "imports yaml somewhere" becomes "reaches yaml.load".
  2. Attribute calls on unknown objects (x.load() where x came from a parameter). Options:
     drop (unsound, precise), or add an edge to every known "*.load" (sound-ish, noisy). PyCG
     (Salis et al., ICSE 2021) uses assignment-graph propagation; you do not need that much.
  3. Module bodies: a module's top-level code runs when it is imported, so importing a module
     creates an edge importer -> module body.
  4. Decorators, callbacks and references: `app.route("/")(handler)`, `map(load_config, xs)`,
     `atexit.register(fn)`. A *reference* to a function (not only a call) should create an
     edge, otherwise every web-framework handler looks dead.

Record what you could not resolve in CallGraph.unresolved so the report can say so.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from vulnrank.reachability.imports import ModuleImports
from vulnrank.reachability.project import ProjectIndex


@dataclass(slots=True)
class CallGraph:
    nodes: set[str] = field(default_factory=set)
    edges: dict[str, set[str]] = field(default_factory=dict)
    # (caller, callee) -> [(relative file path, line)] so reports can point at the call site
    sites: dict[tuple[str, str], list[tuple[str, int]]] = field(default_factory=dict)
    # (caller, line, reason) for calls we could not resolve: getattr, dynamic import, etc.
    unresolved: list[tuple[str, int, str]] = field(default_factory=list)

    def add_edge(self, caller: str, callee: str, site: tuple[str, int] | None = None) -> None:
        """Plumbing helper -- fine for Claude to keep as-is."""
        self.nodes.update((caller, callee))
        self.edges.setdefault(caller, set()).add(callee)
        if site is not None:
            self.sites.setdefault((caller, callee), []).append(site)


def build_call_graph(index: ProjectIndex, imports: dict[str, ModuleImports]) -> CallGraph:
    """Build the call graph for every module in `index` using its resolved imports."""
    raise NotImplementedError(
        "Rafael: for each module, visit FunctionDef/AsyncFunctionDef/ClassDef keeping a scope "
        "stack; for each ast.Call resolve the callee expression (Name / Attribute chain) via the "
        "innermost scope's import bindings, then module-level bindings, then same-module defs. "
        "Add module-body edges for imports. Put unresolvable calls in graph.unresolved."
    )
