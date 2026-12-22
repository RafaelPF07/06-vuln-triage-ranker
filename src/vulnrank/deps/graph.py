"""Dependency graph helpers: depth and shortest path from the project root. PLUMBING."""

from __future__ import annotations

from collections import deque
from collections.abc import Iterable, Mapping

from vulnrank.models import Dependency, DepKind, normalise_name


def bfs_depths(
    roots: Iterable[str], edges: Mapping[str, Iterable[str]]
) -> dict[str, tuple[int, tuple[str, ...]]]:
    """Shortest depth and path for every node reachable from the root's direct deps.

    `roots` are the project's direct dependency names (depth 1). `edges[a]` lists packages that
    `a` depends on. Returns {name: (depth, path)} where path starts at a direct dependency and
    ends at `name`. Names are normalised. Cycles are fine (BFS visits each node once).
    """
    norm_edges = {normalise_name(k): [normalise_name(v) for v in vs] for k, vs in edges.items()}
    out: dict[str, tuple[int, tuple[str, ...]]] = {}
    queue: deque[str] = deque()
    for r in roots:
        n = normalise_name(r)
        if n not in out:
            out[n] = (1, (n,))
            queue.append(n)
    while queue:
        node = queue.popleft()
        depth, path = out[node]
        for child in norm_edges.get(node, []):
            if child not in out:
                out[child] = (depth + 1, (*path, child))
                queue.append(child)
    return out


def annotate(
    deps: Iterable[Dependency], depths: Mapping[str, tuple[int, tuple[str, ...]]]
) -> list[Dependency]:
    """Return copies of deps with kind/depth/via filled from a bfs_depths result."""
    out: list[Dependency] = []
    for d in deps:
        info = depths.get(d.key)
        if info is None:
            out.append(d)  # in the lockfile but unreachable from root (e.g. other platform)
            continue
        depth, path = info
        kind = DepKind.DIRECT if depth == 1 else DepKind.TRANSITIVE
        out.append(
            Dependency(
                name=d.name,
                version=d.version,
                kind=kind,
                depth=depth,
                via=path,
                source_file=d.source_file,
                import_names=d.import_names,
            )
        )
    return out
