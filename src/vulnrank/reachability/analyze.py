"""Reachability verdicts. CORE (written by Claude at Rafael's request, see ADR-007).

  NOT_IMPORTED  no project module imports any of the package's top-level modules, and no string
                names them. Expected for a transitive dependency; never a synonym for "safe".
  REACHABLE     a path exists: entry point -> ... -> a vulnerable symbol
  IMPORTED      imported, but the vulnerable symbols are unknown, or no path reaches one
  UNKNOWN       nothing could be analysed, or symbols are known but there is no entry point

Symbol matching: a graph target T hits vulnerable symbol S if
  T == S                       yaml.load was used
  T starts with S + "."        a method of a vulnerable class was used
  S starts with T + "."        the class or module that contains S was itself used as a value,
                               so its members may be called through a name we cannot follow

Every verdict lists the blind spots that applied to it in ReachabilityResult.caveats.
"""

from __future__ import annotations

from collections import deque
from collections.abc import Sequence

from vulnrank.models import Reachability, ReachabilityResult, VulnerableSymbol
from vulnrank.reachability.callgraph import CallGraph
from vulnrank.reachability.imports import ModuleImports

MAX_SITES = 10


def find_paths(
    graph: CallGraph, sources: Sequence[str], targets: set[str], max_paths: int = 3
) -> list[list[str]]:
    """Up to max_paths shortest paths, one per distinct target reached, shortest first.

    Breadth-first search from all sources at once. Each node keeps the parent that discovered it
    first, which lies on a shortest path; the visited check (`parent`) also stops cycles.
    """
    parent: dict[str, str | None] = {}
    queue: deque[str] = deque()
    for source in sources:
        if source in graph.nodes and source not in parent:
            parent[source] = None
            queue.append(source)
    paths: list[list[str]] = []
    while queue and len(paths) < max_paths:
        node = queue.popleft()
        if node in targets:
            path = [node]
            while (above := parent[path[-1]]) is not None:
                path.append(above)
            paths.append(path[::-1])
        for callee in sorted(graph.edges.get(node, ())):  # sorted: same input, same output
            if callee not in parent:
                parent[callee] = node
                queue.append(callee)
    return paths


def _belongs(name: str, package_modules: Sequence[str]) -> bool:
    return any(name == m or name.startswith(m + ".") for m in package_modules)


def _import_sites(
    graph: CallGraph, imports: dict[str, ModuleImports], package_modules: Sequence[str]
) -> tuple[list[tuple[str, int]], list[tuple[str, int]]]:
    """(import statements, strings) that name the package, as (file, line)."""
    statements: list[tuple[str, int]] = []
    strings: list[tuple[str, int]] = []
    # A project module with the same top-level name shadows the package.
    wanted = [m for m in package_modules if m.partition(".")[0] not in imports]
    for module, mi in imports.items():
        path = graph.files.get(module, module)
        lines = [ln for t, ln in mi.star_imports if _belongs(t, wanted)]
        lines += [b.lineno for b in mi.bindings if _belongs(b.target, wanted)]
        lines += [ln for name, _, ln in mi.modules if _belongs(name, wanted)]
        statements += [(path, ln) for ln in sorted(set(lines))]
        strings += [(path, ln) for s, ln in mi.string_refs if _belongs(s, wanted)]
    return statements, strings


def _matches(node: str, symbol: str) -> bool:
    return node == symbol or node.startswith(symbol + ".") or symbol.startswith(node + ".")


def _general_caveats(graph: CallGraph) -> list[str]:
    """Blind spots that could hide any package."""
    out = []
    dynamic = [(m, ln) for m, ln, why in graph.unresolved if why.startswith("dynamic import")]
    if dynamic:
        module, line = dynamic[0]
        where = f"{graph.files.get(module, module)}:{line}"
        out.append(f"{len(dynamic)} dynamic import(s) with a computed name, e.g. {where}")
    broken = sum(why.startswith("file not parsed") for _, _, why in graph.unresolved)
    if broken:
        out.append(f"{broken} file(s) could not be parsed; only their import lines were read")
    return out


def analyze_advisory(
    graph: CallGraph,
    imports: dict[str, ModuleImports],
    entry_points: Sequence[str],
    package_modules: Sequence[str],
    symbols: Sequence[VulnerableSymbol],
) -> ReachabilityResult:
    """Return the verdict for one advisory. See the module docstring for the rules."""
    if not imports:
        return ReachabilityResult(
            Reachability.UNKNOWN, caveats=["no Python source found to analyse"]
        )
    caveats = _general_caveats(graph)
    statements, strings = _import_sites(graph, imports, package_modules)
    if not statements and not strings:
        caveats.append(
            "no import found in the project's own code; use through another dependency, a plugin "
            "or a template is not visible"
        )
        return ReachabilityResult(Reachability.NOT_IMPORTED, caveats=caveats)

    sites = (statements or strings)[:MAX_SITES]
    if not statements:
        caveats.append("named only in a string (settings or plugin list), assumed to be imported")
    if not symbols:
        caveats.append("no symbol data: the advisory does not say which functions are vulnerable")
        return ReachabilityResult(Reachability.IMPORTED, sites=sites, caveats=caveats)

    names = [s.qualname for s in symbols]
    # Symbol order first, so paths to the symbols listed first are preferred in the report.
    near = sorted(n for n in graph.nodes if n not in imports and any(_matches(n, s) for s in names))
    hits = [n for s in names for n in near if _matches(n, s)]
    hits = list(dict.fromkeys(hits))
    paths = find_paths(graph, entry_points, set(hits), max_paths=len(hits))
    used = [
        (site, caller, callee)
        for (caller, callee), where in graph.sites.items()
        if callee in hits
        for site in where
    ]
    if paths:
        paths.sort(key=lambda p: (len(p), hits.index(p[-1])))
        reached = {p[-1] for p in paths}
        sites = sorted({site for site, _, callee in used if callee in reached})[:MAX_SITES]
        if not any(n == s or n.startswith(s + ".") for n in reached for s in names):
            caveats.append(
                "the object that contains the vulnerable symbol is used as a value; the call "
                "itself was not seen"
            )
        return ReachabilityResult(Reachability.REACHABLE, paths[:3], sites, caveats)

    if not any(e in graph.nodes for e in entry_points):
        caveats.append("no entry point found (library?), so reachability cannot be decided")
        return ReachabilityResult(Reachability.UNKNOWN, sites=sites, caveats=caveats)
    if used:
        sites = sorted({site for site, _, _ in used})[:MAX_SITES]
        caveats.append("the vulnerable symbol is used, but no path from an entry point was found")
    methods = {n.rpartition(".")[2] for n in names}
    lookalikes = sum(
        why.startswith("call on unknown object") and why.rpartition(".")[2][:-2] in methods
        for _, _, why in graph.unresolved
    )
    if lookalikes:
        caveats.append(
            f"{lookalikes} call(s) on objects of unknown type use the same method name as a "
            "vulnerable symbol"
        )
    return ReachabilityResult(Reachability.IMPORTED, sites=sites, caveats=caveats)
