from pathlib import Path

from tests.conftest import FIXTURES, SAMPLE_PROJECT
from vulnrank.deps import discover_dependencies
from vulnrank.deps.graph import bfs_depths
from vulnrank.deps.poetry_lock import parse_poetry_lock
from vulnrank.deps.pyproject import parse_pyproject
from vulnrank.deps.requirements import parse_requirements
from vulnrank.deps.uv_lock import parse_uv_lock
from vulnrank.models import DepKind

LOCK = FIXTURES / "lockfiles"


def by_key(deps):  # type: ignore[no-untyped-def]
    return {d.key: d for d in deps}


def test_bfs_depths_shortest_path_and_cycles() -> None:
    edges = {"a": ["b"], "b": ["c", "a"], "c": [], "d": ["c"]}
    out = bfs_depths(["a", "d"], edges)
    assert out["c"] == (2, ("d", "c"))
    assert out["b"] == (2, ("a", "b"))


def test_requirements_pip_compile_via() -> None:
    res = parse_requirements(LOCK / "reqs_compiled" / "requirements.txt")
    d = by_key(res.dependencies)
    assert d["flask"].kind is DepKind.DIRECT
    assert d["pyyaml"].kind is DepKind.DIRECT
    assert d["jinja2"].kind is DepKind.TRANSITIVE and d["jinja2"].version == "3.0.1"
    assert d["markupsafe"].kind is DepKind.TRANSITIVE
    assert set(d["markupsafe"].via) == {"jinja2", "werkzeug"}
    assert res.unpinned == ["requests"]
    assert any("unpinned" in w for w in res.warnings)


def test_requirements_includes_markers_and_cycles() -> None:
    res = parse_requirements(LOCK / "reqs_include" / "requirements.txt")
    d = by_key(res.dependencies)
    assert d["pyyaml"].version == "5.3"
    assert d["requests"].version == "2.19.0"  # extras stripped
    assert d["django"].version == "3.2.0"  # marker kept out of the version
    assert "urllib3" not in d  # constraints install nothing
    assert any("editable" in w for w in res.warnings)


def test_uv_lock_graph() -> None:
    d = by_key(parse_uv_lock(LOCK / "uv_project" / "uv.lock"))
    assert d["flask"].kind is DepKind.DIRECT and d["flask"].depth == 1
    assert d["pyyaml"].depth == 1  # optional extra of the root counts as direct
    assert d["markupsafe"].depth == 3 and d["markupsafe"].via[0] == "flask"
    assert "pytest" not in d
    assert "uvapp" not in d


def test_uv_lock_include_dev() -> None:
    d = by_key(parse_uv_lock(LOCK / "uv_project" / "uv.lock", include_dev=True))
    assert d["pytest"].depth == 1


def test_poetry_lock_uses_pyproject_roots() -> None:
    d = by_key(parse_poetry_lock(LOCK / "poetry_project" / "poetry.lock"))
    assert d["requests"].kind is DepKind.DIRECT
    assert d["urllib3"].kind is DepKind.TRANSITIVE and d["urllib3"].depth == 2
    assert "pytest" not in d


def test_pyproject_entry_points() -> None:
    info = parse_pyproject(SAMPLE_PROJECT / "pyproject.toml")
    assert info.entry_points == {"sampleapp": "sampleapp.cli:main"}
    assert info.direct == {"pyyaml", "pillow", "jinja2"}
    poetry = parse_pyproject(LOCK / "poetry_project" / "pyproject.toml")
    assert "python" not in poetry.direct and "requests" in poetry.direct
    assert poetry.entry_points["poetryapp"] == "poetryapp.main:run"


def test_discover_prefers_lockfile_and_labels_requirements() -> None:
    assert discover_dependencies(LOCK / "uv_project").source == "uv.lock"
    res = discover_dependencies(SAMPLE_PROJECT)
    assert res.source == "requirements.txt"
    assert all(d.kind is DepKind.DIRECT for d in res.dependencies)
    assert {d.key for d in res.dependencies} == {"pyyaml", "pillow", "jinja2"}


def test_discover_empty(tmp_path: Path) -> None:
    res = discover_dependencies(tmp_path)
    assert res.dependencies == [] and res.warnings
