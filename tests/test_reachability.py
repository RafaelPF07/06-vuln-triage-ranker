"""Reachability on the fixture victim project (tests/fixtures/sample_project). CORE, xfail.

The fixture has three vulnerable dependencies, one per verdict:
  pyyaml  yaml.load called via sampleapp.cli.main -> config.load_config -> config._parse  REACHABLE
  pillow  PIL.ImageFont imported in legacy/banner.py, draw_banner never called              IMPORTED
  jinja2  never imported                                                                    NOT_IMPORTED
and one blind spot: plugins.py uses importlib.import_module with a runtime name.
"""

import pytest

from tests.conftest import SAMPLE_PROJECT
from vulnrank.models import Reachability, VulnerableSymbol
from vulnrank.reachability.analyze import analyze_advisory, find_paths
from vulnrank.reachability.callgraph import CallGraph, build_call_graph
from vulnrank.reachability.imports import ModuleImports, collect_imports
from vulnrank.reachability.project import ProjectIndex, index_project


def test_project_index_plumbing() -> None:
    # Plumbing: must pass now.
    idx = index_project(SAMPLE_PROJECT)
    assert set(idx.modules) == {
        "sampleapp", "sampleapp.cli", "sampleapp.config", "sampleapp.plugins",
        "sampleapp.legacy", "sampleapp.legacy.banner",
    }  # fmt: skip
    assert "sampleapp.cli.main" in idx.entry_points  # from [project.scripts]
    assert "sampleapp.cli" in idx.entry_points  # has an `if __name__ == "__main__"` block


def test_callgraph_add_edge_helper() -> None:
    g = CallGraph()
    g.add_edge("a", "b", ("a.py", 3))
    assert g.edges == {"a": {"b"}} and g.sites[("a", "b")] == [("a.py", 3)]


xfail_core = pytest.mark.xfail(reason="core: not implemented yet", strict=False)


@pytest.fixture
def analysed() -> tuple[ProjectIndex, dict[str, ModuleImports], CallGraph]:
    idx = index_project(SAMPLE_PROJECT)
    imports = {n: collect_imports(m.source, n, m.is_package) for n, m in idx.modules.items()}
    return idx, imports, build_call_graph(idx, imports)


YAML = [VulnerableSymbol("yaml.load"), VulnerableSymbol("yaml.full_load")]
PIL_FONT = [VulnerableSymbol("PIL.ImageFont.truetype")]
JINJA = [VulnerableSymbol("jinja2.filters.do_xmlattr")]


@pytest.mark.core
@xfail_core
def test_callgraph_resolves_alias_call(analysed) -> None:  # type: ignore[no-untyped-def]
    _, _, g = analysed
    assert "yaml.load" in g.edges["sampleapp.config._parse"]
    assert "sampleapp.config._parse" in g.edges["sampleapp.config.load_config"]
    assert "sampleapp.config.load_config" in g.edges["sampleapp.cli.main"]


@pytest.mark.core
@xfail_core
def test_reachable_via_alias(analysed) -> None:  # type: ignore[no-untyped-def]
    idx, imports, g = analysed
    r = analyze_advisory(g, imports, idx.entry_points, ("yaml", "_yaml"), YAML)
    assert r.status is Reachability.REACHABLE
    assert r.paths and r.paths[0][0] == "sampleapp.cli.main" and r.paths[0][-1] == "yaml.load"
    assert any(path.endswith("config.py") for path, _ in r.sites)


@pytest.mark.core
@xfail_core
def test_imported_but_not_reachable(analysed) -> None:  # type: ignore[no-untyped-def]
    idx, imports, g = analysed
    r = analyze_advisory(g, imports, idx.entry_points, ("PIL",), PIL_FONT)
    assert r.status is Reachability.IMPORTED
    assert r.paths == []


@pytest.mark.core
@xfail_core
def test_dynamic_import_is_a_caveat_not_silence(analysed) -> None:  # type: ignore[no-untyped-def]
    idx, imports, g = analysed
    r = analyze_advisory(g, imports, idx.entry_points, ("PIL",), PIL_FONT)
    assert any("dynamic" in c.lower() for c in r.caveats)


@pytest.mark.core
@xfail_core
def test_not_imported(analysed) -> None:  # type: ignore[no-untyped-def]
    idx, imports, g = analysed
    r = analyze_advisory(g, imports, idx.entry_points, ("jinja2",), JINJA)
    assert r.status in (Reachability.NOT_IMPORTED, Reachability.UNKNOWN)
    # The dynamic import in plugins.py could load anything; a careful analyser says so.
    assert r.caveats


@pytest.mark.core
@xfail_core
def test_no_symbol_data_means_imported_not_reachable(analysed) -> None:  # type: ignore[no-untyped-def]
    idx, imports, g = analysed
    r = analyze_advisory(g, imports, idx.entry_points, ("PIL",), [])
    assert r.status is Reachability.IMPORTED
    assert any("symbol" in c.lower() for c in r.caveats)


@pytest.mark.core
@xfail_core
def test_find_paths_shortest_first() -> None:
    g = CallGraph()
    for a, b in [("main", "x"), ("x", "vuln"), ("main", "y"), ("y", "z"), ("z", "vuln")]:
        g.add_edge(a, b)
    paths = find_paths(g, ["main"], {"vuln"}, max_paths=1)
    assert paths == [["main", "x", "vuln"]]


@pytest.mark.core
@xfail_core
def test_find_paths_handles_cycles() -> None:
    g = CallGraph()
    for a, b in [("main", "a"), ("a", "b"), ("b", "a")]:
        g.add_edge(a, b)
    assert find_paths(g, ["main"], {"vuln"}) == []
