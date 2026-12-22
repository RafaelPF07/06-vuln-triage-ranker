"""Reachability verdicts. CORE -- Rafael writes this. Claude: explain, review, test; do not implement.

For one advisory, given:
  * the call graph,
  * the entry points (console scripts, __main__ modules, optionally every public function for
    libraries -- a library has no single entry point, its callers are the entry points),
  * the vulnerable symbols (may be empty),
  * the top-level module names of the vulnerable distribution (PyYAML -> ("yaml", "_yaml")),
decide one of:

  REACHABLE     a path exists entry point -> ... -> a vulnerable symbol
  IMPORTED      the package is imported somewhere, but no path reaches a vulnerable symbol,
                OR we do not know the vulnerable symbols (so we cannot say more)
  NOT_IMPORTED  no project module imports any of the package's top-level modules
                (directly or via star import), and there are no unresolved dynamic imports
                that could load it
  UNKNOWN       analysis failed (parse errors in relevant files, no entry points, etc.)

Symbol matching rule (decide and document it): a call target T hits vulnerable symbol S if
T == S, or T starts with S + "." (calling a method of a vulnerable class), and possibly if S
starts with T + "." when T is a module/class *passed around* rather than called.

A transitive dependency (depth >= 2) is usually not imported by the project at all; the risk
path is project -> direct dep -> vulnerable transitive dep. This analyser only looks at the
project's own code, so for transitive deps NOT_IMPORTED is expected and must NOT be read as
"safe". Decide how scoring treats that (see scoring.py) and say so in the report caveats.

Be explicit in ReachabilityResult.caveats about blind spots that applied to this verdict.
"""

from __future__ import annotations

from collections.abc import Sequence

from vulnrank.models import ReachabilityResult, VulnerableSymbol
from vulnrank.reachability.callgraph import CallGraph
from vulnrank.reachability.imports import ModuleImports


def find_paths(
    graph: CallGraph, sources: Sequence[str], targets: set[str], max_paths: int = 3
) -> list[list[str]]:
    """Up to max_paths shortest paths from any source to any node matching a target.

    BFS from all sources at once, keeping a parent pointer per node; reconstruct paths.
    """
    raise NotImplementedError(
        "Rafael: multi-source BFS over graph.edges with a parent dict; stop when you have "
        "max_paths distinct targets reached; return paths as lists of qualified names."
    )


def analyze_advisory(
    graph: CallGraph,
    imports: dict[str, ModuleImports],
    entry_points: Sequence[str],
    package_modules: Sequence[str],
    symbols: Sequence[VulnerableSymbol],
) -> ReachabilityResult:
    """Return the verdict for one advisory. See module docstring for the decision rules."""
    raise NotImplementedError(
        "Rafael: (1) NOT_IMPORTED check over imports; (2) if no symbols -> IMPORTED with a "
        "'no symbol data' caveat; (3) find_paths from entry points to symbols -> REACHABLE "
        "with paths and call sites; (4) else IMPORTED, adding caveats for unresolved calls."
    )
