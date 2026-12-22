"""Call graph construction. CORE (written by Claude at Rafael's request, see ADR-007).

Design choices are argued in docs/DECISIONS.md, ADR-005. In short:

Nodes are qualified names:
  * project functions, methods and classes: "sampleapp.config.load_config", "app.Server.start"
  * module bodies (code that runs at import time): "sampleapp.config" itself
  * external targets, kept as leaves: "yaml.load", "PIL.ImageFont.truetype"

An edge A -> B means "running A may run B". Edges come from:
  * reading a name or attribute chain that resolves to something (calls AND references)
  * importing a project module (its body runs, and its parent packages' bodies)
  * a class, to each of its methods and to its base classes (over-approximation, covers
    `obj.method()` on objects of unknown type, and overrides)
  * registering decorators (`@app.route(...)`), from the defining scope to the function
  * dotted strings that exactly name project code (Django settings, URL configuration)

What cannot be resolved goes in CallGraph.unresolved so the report can say so.

The builder makes two passes over each module. Pass 1 (_Collector) records what every scope
binds: definitions, imports, parameters, simple assignments. Pass 2 (_EdgeVisitor) walks the
code again and resolves each expression through those bindings.
"""

from __future__ import annotations

import ast
import builtins
from dataclasses import dataclass, field

from vulnrank.reachability.imports import ModuleImports
from vulnrank.reachability.project import ProjectIndex

_BUILTINS = frozenset(dir(builtins))
# Decorators that wrap or describe a function but do not hand it to anyone who will call it.
_PASSIVE_DECORATORS = frozenset(
    [
        "property",
        "staticmethod",
        "classmethod",
        "abstractmethod",
        "overload",
        "wraps",
        "lru_cache",
        "cache",
        "cached_property",
        "contextmanager",
        "asynccontextmanager",
        "dataclass",
        "total_ordering",
        "setter",
        "getter",
        "deleter",
        "override",
        "final",
    ]
)
_MAX_DEPTH = 25  # alias chains longer than this are cut (also stops cyclic aliases)

_FuncNode = ast.FunctionDef | ast.AsyncFunctionDef


@dataclass(slots=True)
class CallGraph:
    nodes: set[str] = field(default_factory=set)
    edges: dict[str, set[str]] = field(default_factory=dict)
    # (caller, callee) -> [(relative file path, line)] so reports can point at the call site
    sites: dict[tuple[str, str], list[tuple[str, int]]] = field(default_factory=dict)
    # (caller, line, reason) for calls we could not resolve: getattr, dynamic import, etc.
    unresolved: list[tuple[str, int, str]] = field(default_factory=list)
    # project module name -> relative file path, for pointing at import statements
    files: dict[str, str] = field(default_factory=dict)

    def add_edge(self, caller: str, callee: str, site: tuple[str, int] | None = None) -> None:
        self.nodes.update((caller, callee))
        self.edges.setdefault(caller, set()).add(callee)
        if site is not None:
            self.sites.setdefault((caller, callee), []).append(site)


@dataclass(slots=True)
class _Scope:
    """What one module, class or function binds. Values are looked up lazily."""

    name: str
    kind: str  # "module", "class" or "function"
    parent: _Scope | None = None
    imports: dict[str, set[str]] = field(default_factory=dict)
    defs: set[str] = field(default_factory=set)
    params: set[str] = field(default_factory=set)  # parameters of unknown type
    # name -> [(expression it was given, scope to evaluate that in)]; an annotation counts too
    assigns: dict[str, list[tuple[ast.expr, _Scope]]] = field(default_factory=dict)
    bases: list[ast.expr] = field(default_factory=list)  # classes only
    self_name: str | None = None  # methods only: usually "self" or "cls"
    globals: set[str] = field(default_factory=set)  # names declared `global` here


class _Collector(ast.NodeVisitor):
    """Pass 1: create the scopes and record what each binds."""

    def __init__(self, scopes: dict[str, _Scope], module: str) -> None:
        self.scopes = scopes
        self.scope = self.module = scopes.setdefault(module, _Scope(module, "module"))

    def _enter(self, node: _FuncNode | ast.ClassDef, kind: str) -> _Scope:
        self.scope.defs.add(node.name)
        name = f"{self.scope.name}.{node.name}"
        # Two definitions of one name (if/else, @overload) share a scope: keep both views.
        return self.scopes.setdefault(name, _Scope(name, kind, self.scope))

    def _visit_body(self, node: _FuncNode | ast.ClassDef, scope: _Scope) -> None:
        outer, self.scope = self.scope, scope
        for stmt in node.body:
            self.visit(stmt)
        self.scope = outer

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        scope = self._enter(node, "class")
        scope.bases.extend(node.bases)
        self._visit_body(node, scope)

    def _visit_function(self, node: _FuncNode) -> None:
        scope = self._enter(node, "function")
        args = [*node.args.posonlyargs, *node.args.args]
        static = any(
            isinstance(d, ast.Name) and d.id == "staticmethod" for d in node.decorator_list
        )
        if self.scope.kind == "class" and args and not static:
            scope.self_name = args.pop(0).arg
        for arg in [*args, *node.args.kwonlyargs, node.args.vararg, node.args.kwarg]:
            if arg is None:
                continue
            if isinstance(arg.annotation, ast.Name | ast.Attribute):
                scope.assigns.setdefault(arg.arg, []).append((arg.annotation, self.scope))
            else:
                scope.params.add(arg.arg)
        self._visit_body(node, scope)

    visit_FunctionDef = _visit_function
    visit_AsyncFunctionDef = _visit_function

    def _record(self, target: ast.expr, value: ast.expr) -> None:
        if not isinstance(value, ast.Name | ast.Attribute | ast.Call | ast.Await):
            return
        scope, name = self.scope, ""
        if isinstance(target, ast.Name):
            name = target.id
        elif (
            isinstance(target, ast.Attribute)
            and isinstance(target.value, ast.Name)
            and target.value.id == self.scope.self_name
            and self.scope.parent is not None
        ):
            scope, name = self.scope.parent, target.attr  # self.x = ... belongs to the class
        if name in scope.globals:
            scope = self.module
        if name:
            scope.assigns.setdefault(name, []).append((value, self.scope))

    def visit_Global(self, node: ast.Global) -> None:
        self.scope.globals.update(node.names)

    def visit_Assign(self, node: ast.Assign) -> None:
        for target in node.targets:
            self._record(target, node.value)
        self.generic_visit(node)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        if node.value is not None:
            self._record(node.target, node.value)
        self.generic_visit(node)

    def visit_withitem(self, node: ast.withitem) -> None:
        if node.optional_vars is not None:
            self._record(node.optional_vars, node.context_expr)
        self.generic_visit(node)


class _Resolver:
    """Turns expressions into the set of qualified names they may refer to."""

    def __init__(self, scopes: dict[str, _Scope], imports: dict[str, ModuleImports]) -> None:
        self.scopes = scopes
        self._cache: dict[tuple[str, str], set[str]] = {}
        self._partial: dict[tuple[str, str], set[str]] = {}
        self._active: set[tuple[str, str]] = set()  # names being resolved right now
        self._cut = False  # a cycle or the depth limit truncated the current answer
        self.stars = {name: [t for t, _ in mi.star_imports] for name, mi in imports.items()}
        for mi in imports.values():
            for b in mi.bindings:
                scope = scopes.get(b.scope)
                if scope is not None:
                    scope.imports.setdefault(b.local_name, set()).add(b.target)

    def is_project(self, name: str) -> bool:
        return name in self.scopes

    def owner_prefix(self, name: str) -> str | None:
        """Longest prefix of a dotted name that is a project module, class or function."""
        while name:
            if name in self.scopes:
                return name
            name = name.rpartition(".")[0]
        return None

    def canon(self, name: str, depth: int = 0) -> set[str]:
        """Follow a dotted name through project re-exports and base classes.

        "app.compat.load", where app/compat.py says `from yaml import load`, gives {"yaml.load"}.
        A name that does not start in the project is external and returned as it is.
        """
        prefix = self.owner_prefix(name)
        if prefix is None or prefix == name:
            return {name}
        if depth > _MAX_DEPTH:
            return set()
        scope = self.scopes[prefix]
        if scope.kind == "function":
            return set()  # attribute of a function's return value: unknown type
        first, _, rest = name[len(prefix) + 1 :].partition(".")
        found = self._in_scope(scope, first, depth + 1)
        if not found and scope.kind == "class":
            for base in scope.bases:
                for b in self.targets(base, scope.parent or scope, depth + 1):
                    found = found | self.canon(f"{b}.{first}", depth + 1)
        if not found:
            # Bound here to something we cannot name (or still resolving it): unknown. Returning
            # the name instead would let `self.x = self.x.y` grow longer on every step.
            return set() if first in scope.assigns else {name}
        if not rest:
            return found
        return {t for f in found for t in self.canon(f"{f}.{rest}", depth + 1)}

    def _in_scope(self, scope: _Scope, name: str, depth: int) -> set[str]:
        """Targets of a name bound directly in this scope (empty if it is not bound here).

        Results are cached. A name already being resolved further up the stack is cyclic
        (`qs = qs.filter()`, modules importing each other) and adds nothing new. An answer cut
        short that way is only complete for the outermost name, so only that one is cached for
        good; the others are remembered until the outermost call ends, which keeps large import
        cycles from being explored again and again.
        """
        key = scope.name, name
        if key in self._cache:
            return self._cache[key]
        if key in self._partial:
            self._cut = True
            return self._partial[key]
        if key in self._active or depth > _MAX_DEPTH:
            self._cut = True
            return set()
        if not self._active:
            self._cut = False
        self._active.add(key)
        out = self._bound(scope, name, depth)
        self._active.discard(key)
        if not self._cut or not self._active:
            self._cache[key] = out
        else:
            self._partial[key] = out
        if not self._active:
            self._partial.clear()
        return out

    def _bound(self, scope: _Scope, name: str, depth: int) -> set[str]:
        out: set[str] = set()
        if name in scope.defs:
            out.add(f"{scope.name}.{name}")
        for target in scope.imports.get(name, ()):
            out |= self.canon(target, depth + 1)
        for expr, where in scope.assigns.get(name, ()):
            out |= self.targets(expr, where, depth + 1)
        if not out and scope.kind == "module" and name not in _BUILTINS:
            for star in self.stars.get(scope.name, ()):
                owner = self.scopes.get(star)
                if owner is None:
                    out.add(f"{star}.{name}")  # `from yaml import *`: it may come from there
                else:
                    out |= self._in_scope(owner, name, depth + 1)
        return out

    def _name(self, name: str, scope: _Scope, depth: int) -> set[str]:
        """Python's lookup order: this scope, enclosing functions, module. Class scopes are
        skipped unless the code sits directly in the class body."""
        current: _Scope | None = scope
        while current is not None:
            if current is scope or current.kind != "class":
                if name == current.self_name and current.parent is not None:
                    return {current.parent.name}
                found = self._in_scope(current, name, depth)
                if found or name in current.params:
                    return found
            current = current.parent
        return set()

    def targets(self, expr: ast.expr, scope: _Scope, depth: int = 0) -> set[str]:
        """What an expression may refer to. A call stands for "something the callee returned",
        so `YAML().load` becomes "yaml.YAML.load". Instances and classes are not told apart."""
        if depth > _MAX_DEPTH:
            return set()
        if isinstance(expr, ast.Name):
            return self._name(expr.id, scope, depth)
        if isinstance(expr, ast.Await):
            return self.targets(expr.value, scope, depth + 1)
        if isinstance(expr, ast.Attribute):
            return {
                t
                for base in self.targets(expr.value, scope, depth + 1)
                for t in self.canon(f"{base}.{expr.attr}", depth + 1)
            }
        if isinstance(expr, ast.Call):
            literal = getattr_literal(expr)
            if literal is not None:
                obj, attr = literal
                return {
                    t
                    for base in self.targets(obj, scope, depth + 1)
                    for t in self.canon(f"{base}.{attr}", depth + 1)
                }
            if isinstance(expr.func, ast.Name) and expr.func.id == "super":
                cls = scope.parent if scope.kind == "function" else None
                bases = cls.bases if cls is not None and cls.kind == "class" else []
                where = cls.parent if cls is not None and cls.parent is not None else scope
                return {t for b in bases for t in self.targets(b, where, depth + 1)}
            called = self.targets(expr.func, scope, depth + 1)
            builtin = isinstance(expr.func, ast.Name) and expr.func.id == "__import__"
            if (builtin or "importlib.import_module" in called) and expr.args:
                name = expr.args[0]
                if isinstance(name, ast.Constant) and isinstance(name.value, str):
                    # `import_module("a.b")` returns a.b, `__import__("a.b")` returns a.
                    module = name.value.partition(".")[0] if builtin else name.value
                    return {module} if module else called
            # A project function's return type is unknown; a class or external callee is kept.
            return {t for t in called if t not in self.scopes or self.scopes[t].kind == "class"}
        return set()


def getattr_literal(call: ast.Call) -> tuple[ast.expr, str] | None:
    """`getattr(obj, "name")` is an ordinary attribute read; return (obj, "name")."""
    if isinstance(call.func, ast.Name) and call.func.id == "getattr" and len(call.args) >= 2:
        attr = call.args[1]
        if isinstance(attr, ast.Constant) and isinstance(attr.value, str):
            return call.args[0], attr.value
    return None


class _EdgeVisitor(ast.NodeVisitor):
    """Pass 2: walk one module and add edges from the code that runs to what it refers to."""

    def __init__(
        self, graph: CallGraph, resolver: _Resolver, module: str, path: str, framework: bool
    ) -> None:
        self.graph = graph
        self.resolver = resolver
        self.path = path
        self.framework = framework
        self.scope = resolver.scopes[module]
        self.owner = module  # the node whose execution runs the code being visited

    def _edge(self, target: str, lineno: int, owner: str | None = None) -> None:
        source = owner or self.owner
        if target == source:
            return
        self.graph.add_edge(source, target, (self.path, lineno))
        # An unknown attribute of a project class still means the class is in use.
        prefix = self.resolver.owner_prefix(target)
        if prefix not in (None, target, source):
            self.graph.add_edge(source, str(prefix), (self.path, lineno))

    def _reference(self, node: ast.expr) -> bool:
        found = self.resolver.targets(node, self.scope)
        for target in found:
            self._edge(target, node.lineno)
        return bool(found)

    # ---- definitions ---------------------------------------------------------------------

    def _decorators(self, node: _FuncNode | ast.ClassDef, name: str) -> None:
        for dec in node.decorator_list:
            self.visit(dec)
            head = dec.func if isinstance(dec, ast.Call) else dec
            last = head.attr if isinstance(head, ast.Attribute) else getattr(head, "id", "")
            if last not in _PASSIVE_DECORATORS:
                self._edge(name, node.lineno)

    def _visit_function(self, node: _FuncNode) -> None:
        name = f"{self.scope.name}.{node.name}"
        self.graph.nodes.add(name)
        self._decorators(node, name)
        for default in [*node.args.defaults, *node.args.kw_defaults]:
            if default is not None:
                self.visit(default)  # defaults run when the function is defined
        if self.scope.kind == "class":
            self._edge(name, node.lineno, owner=self.scope.name)
        outer = self.scope, self.owner
        self.scope, self.owner = self.resolver.scopes[name], name
        for stmt in node.body:
            self.visit(stmt)
        self.scope, self.owner = outer

    visit_FunctionDef = _visit_function
    visit_AsyncFunctionDef = _visit_function

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        name = f"{self.scope.name}.{node.name}"
        self.graph.nodes.add(name)
        self._decorators(node, name)
        external_base = False
        for base in node.bases:
            for target in self.resolver.targets(base, self.scope):
                self._edge(target, node.lineno, owner=name)
                external_base |= not self.resolver.is_project(target)
        if self.framework and external_base:
            # Django models, commands, admin classes...: found by the framework, not by a call.
            self._edge(name, node.lineno)
        for kw in node.keywords:
            self.visit(kw.value)
        if self.scope.kind == "class":
            self._edge(name, node.lineno, owner=self.scope.name)
        outer = self.scope
        self.scope = self.resolver.scopes[name]
        for stmt in node.body:  # a class body runs when the class is defined: same owner
            self.visit(stmt)
        self.scope = outer

    # ---- expressions ---------------------------------------------------------------------

    def visit_Name(self, node: ast.Name) -> None:
        if isinstance(node.ctx, ast.Load):
            self._reference(node)

    def visit_Attribute(self, node: ast.Attribute) -> None:
        found = self._reference(node)
        root: ast.expr = node
        while isinstance(root, ast.Attribute):
            root = root.value
        # `f(x).y`: the call inside runs too. For a plain chain the whole name says it all,
        # unless it did not resolve.
        if not isinstance(root, ast.Name) or not found:
            self.visit(root)

    def visit_Call(self, node: ast.Call) -> None:
        func = node.func
        if isinstance(func, ast.Attribute) and not self.resolver.targets(func, self.scope):
            reason = f"call on unknown object: .{func.attr}()"
            self.graph.unresolved.append((self.owner, node.lineno, reason))
        elif isinstance(func, ast.Name) and func.id in ("exec", "eval"):
            self.graph.unresolved.append((self.owner, node.lineno, f"{func.id}() of runtime code"))
        elif isinstance(func, ast.Name) and func.id == "getattr" and len(node.args) >= 2:
            if getattr_literal(node) is None:
                reason = "getattr with computed name"
                self.graph.unresolved.append((self.owner, node.lineno, reason))
            else:
                self._reference(node)
        self.generic_visit(node)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        if node.value is not None:  # the annotation is a type, not something that runs
            self.visit(node.value)


def _import_edges(
    graph: CallGraph, resolver: _Resolver, mi: ModuleImports, modules: set[str]
) -> None:
    """Importing a project module runs its body and the bodies of its parent packages."""
    path = graph.files[mi.module]
    statements = [(b.target, b.scope, b.lineno) for b in mi.bindings]
    statements += [(name, scope, lineno) for name, scope, lineno in mi.modules]
    statements += [(target, mi.module, lineno) for target, lineno in mi.star_imports]
    for target, scope_name, lineno in statements:
        scope = resolver.scopes.get(scope_name)
        while scope is not None and scope.kind == "class":
            scope = scope.parent
        owner = scope.name if scope is not None else mi.module
        while target:
            if target in modules and target != owner:
                graph.add_edge(owner, target, (path, lineno))
            target = target.rpartition(".")[0]
    for text, lineno in mi.string_refs:
        if resolver.owner_prefix(text) is None:
            continue
        for target in resolver.canon(text):
            if resolver.is_project(target) and target != mi.module:
                graph.add_edge(mi.module, target, (path, lineno))


def build_call_graph(index: ProjectIndex, imports: dict[str, ModuleImports]) -> CallGraph:
    """Build the call graph for every module in `index` using its resolved imports."""
    graph = CallGraph()
    scopes: dict[str, _Scope] = {}
    parsed = {name: m for name, m in index.modules.items() if m.tree is not None}
    # All module scopes first, so that a function never claims a submodule's name.
    for name in parsed:
        scopes[name] = _Scope(name, "module")
    for name, mod in parsed.items():
        assert mod.tree is not None
        collector = _Collector(scopes, name)
        for stmt in mod.tree.body:
            collector.visit(stmt)

    resolver = _Resolver(scopes, {n: mi for n, mi in imports.items() if n in parsed})
    modules = set(parsed)
    for name, mod in index.modules.items():
        graph.files[name] = mod.path.relative_to(index.root).as_posix()
    for name, mod in parsed.items():
        assert mod.tree is not None
        graph.nodes.add(name)
        visitor = _EdgeVisitor(graph, resolver, name, graph.files[name], bool(index.framework))
        for stmt in mod.tree.body:
            visitor.visit(stmt)
        if name in imports:
            _import_edges(graph, resolver, imports[name], modules)
            for lineno, why in imports[name].dynamic:
                if "literal" not in why:
                    graph.unresolved.append((name, lineno, why))
    for name, mod in index.modules.items():
        if mod.tree is None:
            graph.unresolved.append((name, 0, f"file not parsed: {mod.parse_error}"))

    # A console script may name a re-export ("pkg:main"); running it imports its module first.
    for entry in index.entry_points:
        for target in resolver.canon(entry):
            if target != entry:
                graph.add_edge(entry, target)
        prefix = entry
        while prefix:
            if prefix in modules and prefix != entry:
                graph.add_edge(entry, prefix)
            prefix = prefix.rpartition(".")[0]
    return graph
