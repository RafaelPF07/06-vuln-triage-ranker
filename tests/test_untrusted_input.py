"""The scanned project and the advisories are untrusted. Nothing in them may crash the scan, read
files outside the project, or put markup, links or terminal codes into a report."""

from __future__ import annotations

import json
import sys
from io import StringIO
from pathlib import Path

import httpx
import pytest
from rich.console import Console
from typer.testing import CliRunner

from vulnrank.cache import DiskCache
from vulnrank.cli import app
from vulnrank.clients.epss import EpssClient
from vulnrank.clients.kev import KevClient
from vulnrank.clients.osv import OsvClient
from vulnrank.config import Settings
from vulnrank.deps import discover_dependencies
from vulnrank.files import is_inside
from vulnrank.models import (
    Advisory,
    Dependency,
    DepKind,
    Finding,
    Reachability,
    ReachabilityResult,
    Report,
    VulnerableSymbol,
)
from vulnrank.output.markdown import render_markdown
from vulnrank.output.sarif import find_pin_line, render_sarif, repository_root
from vulnrank.output.table import render_table
from vulnrank.pipeline import Clients, run_reachability, scan
from vulnrank.scoring import rank

EVIL = (
    "![x](https://evil.example/p.png) <img src=x> [red]boo[/red] \x1b[2J\x1b]0;t\x07 @team\r\n# h"
)


def _finding(**dep: str) -> Finding:
    dependency = Dependency(dep.get("name", "pkg"), dep.get("version", "1.0"), DepKind.DIRECT, 1)
    return Finding(dependency, Advisory("GHSA-aaaa-bbbb-cccc", (), "pkg", summary=EVIL))


def _report(finding: Finding, *warnings: str) -> Report:
    return Report("p", "now", "0", rank([finding]), 1, list(warnings))


# ---- reading files ------------------------------------------------------------------------


def test_requirements_include_cannot_leave_the_project(tmp_path: Path) -> None:
    (tmp_path / "secret.txt").write_text("db-password hunter2\nflask==1.0\n", encoding="utf-8")
    project = tmp_path / "project"
    project.mkdir()
    (project / "requirements.txt").write_text("-r ../secret.txt\nyaml==1\n", encoding="utf-8")
    found = discover_dependencies(project)
    assert [d.name for d in found.dependencies] == ["yaml"]
    assert "hunter2" not in " ".join(found.warnings)
    assert any("outside the project" in w for w in found.warnings)


def test_include_of_a_missing_file_or_url_is_a_warning(tmp_path: Path) -> None:
    text = "-r gone.txt\n-r https://evil.example/r.txt\nyaml==1\n"
    (tmp_path / "requirements.txt").write_text(text, encoding="utf-8")
    found = discover_dependencies(tmp_path)
    assert [d.name for d in found.dependencies] == ["yaml"]
    assert sum("not read" in w for w in found.warnings) == 2


@pytest.mark.parametrize("encoding", ["utf-16", "utf-8-sig", "latin-1"])
def test_requirements_encodings(tmp_path: Path, encoding: str) -> None:
    # `pip freeze > requirements.txt` in Windows PowerShell writes UTF-16.
    (tmp_path / "requirements.txt").write_bytes("# caf\xe9\nyaml==1\n".encode(encoding))
    assert [d.name for d in discover_dependencies(tmp_path).dependencies] == ["yaml"]


def test_hostile_python_files_do_not_stop_the_scan(tmp_path: Path) -> None:
    (tmp_path / "chain.py").write_text("import yaml\nx" + ".a" * 20_000 + "\n", encoding="utf-8")
    (tmp_path / "sum.py").write_text("import lxml\ny = " + "1+" * 20_000 + "1\n", encoding="utf-8")
    (tmp_path / "nul.py").write_bytes(b"import git\n\0\n")
    (tmp_path / "folder.py").mkdir()
    (tmp_path / "ok.py").write_text("import flask\n", encoding="utf-8")
    deps = [
        Dependency(n, "1", import_names=(n,)) for n in ("yaml", "lxml", "git", "flask", "absent")
    ]
    findings = [Finding(d, Advisory("X-1", (), d.name)) for d in deps]
    run_reachability(tmp_path, findings)
    status = {f.dependency.name: f.reachability.status for f in findings}
    assert status.pop("absent") is Reachability.NOT_IMPORTED
    assert set(status.values()) == {Reachability.IMPORTED}
    assert any("could not be parsed" in c for c in findings[0].reachability.caveats)


def test_huge_python_file_is_only_searched_for_imports(tmp_path: Path) -> None:
    (tmp_path / "big.py").write_text("import yaml\n" + "x = 1\n" * 900_000, encoding="utf-8")
    finding = Finding(Dependency("yaml", "1", import_names=("yaml",)), Advisory("X-1", (), "yaml"))
    run_reachability(tmp_path, [finding])
    assert finding.reachability.status is Reachability.IMPORTED
    assert any("could not be parsed" in c for c in finding.reachability.caveats)


def test_link_out_of_the_project_is_not_followed(tmp_path: Path) -> None:
    outside, project = tmp_path / "outside", tmp_path / "project"
    outside.mkdir()
    project.mkdir()
    (outside / "x.py").write_text("import yaml\n", encoding="utf-8")
    (outside / "uv.lock").write_text("", encoding="utf-8")
    (project / "a.py").write_text("x = 1\n", encoding="utf-8")
    if sys.platform == "win32":  # a junction needs no privilege, unlike a symlink
        import _winapi

        _winapi.CreateJunction(str(outside), str(project / "link"))
    else:
        (project / "link").symlink_to(outside)
        (project / "b.py").symlink_to(outside / "x.py")
        (project / "uv.lock").symlink_to(outside / "uv.lock")
        assert discover_dependencies(project).source == "none"
    assert not is_inside(project / "link" / "x.py", project)
    finding = Finding(Dependency("yaml", "1", import_names=("yaml",)), Advisory("X-1", (), "yaml"))
    run_reachability(project, [finding])
    assert finding.reachability.status is Reachability.NOT_IMPORTED


def test_broken_lockfile_is_a_clean_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("VULNRANK_CACHE_DIR", str(tmp_path / "c"))
    (tmp_path / "uv.lock").write_text("not [ toml", encoding="utf-8")
    result = CliRunner().invoke(app, ["scan", str(tmp_path)])
    assert result.exit_code == 2
    assert "uv.lock" in result.output and "Traceback" not in result.output


# ---- writing reports ----------------------------------------------------------------------


def test_markdown_report_neutralises_markup() -> None:
    finding = _finding(version="1.0`|<b>")
    finding.reachability = ReachabilityResult(
        Reachability.REACHABLE, [["a`b", "<script>"]], [("x.py", 1)], [EVIL]
    )
    text = render_markdown(_report(finding, EVIL))
    for bad in ("![x](", "<img", "<b>", "\x1b", "\x07", "\n# h", " @team", "\r", "a`b"):
        assert bad not in text, bad
    row = next(line for line in text.splitlines() if line.startswith("| 1 |"))
    assert row.replace("\\|", "").count("|") == 10


def test_terminal_table_neutralises_markup() -> None:
    out = StringIO()
    finding = _finding(version="[red]1[/red]\x1b[2J")
    render_table(_report(finding, EVIL), console=Console(file=out, width=200))
    assert "\x1b" not in out.getvalue()
    assert "[red]1[/red]" in out.getvalue() and "[red]boo[/red]" in out.getvalue()


def test_sarif_text_cannot_carry_links_or_control_characters() -> None:
    sarif = json.loads(render_sarif(_report(_finding(), EVIL)))
    run = sarif["runs"][0]
    message = run["results"][0]["message"]["text"]
    # In SARIF plain text, [label](target) is a link.
    assert "](" not in message and "\x1b" not in json.dumps(run)
    notes = run["invocations"][0]["toolExecutionNotifications"]
    assert notes[0]["level"] == "warning"


# ---- wording and identity -----------------------------------------------------------------


def test_nothing_checked_is_not_reported_as_clean(tmp_path: Path) -> None:
    empty = Report("p", "now", "0", [], 0, ["No dependency files found"])
    assert "No known vulnerabilities" not in render_markdown(empty)
    assert "Nothing was checked" in render_markdown(empty)
    out = StringIO()
    render_table(empty, console=Console(file=out, width=200))
    assert "Nothing was checked" in out.getvalue()


def test_no_path_wording_names_the_limit() -> None:
    finding = _finding()
    for status in (Reachability.NOT_IMPORTED, Reachability.IMPORTED):
        finding.advisory.symbols = (VulnerableSymbol("pkg.f"),)
        finding.reachability = ReachabilityResult(status)
        assert "not proof of safety" in " ".join(rank([finding])[0].explanation)


def test_pin_line_in_poetry_lock_is_the_package_not_a_dependent(tmp_path: Path) -> None:
    text = (
        '[[package]]\nname = "flask"\nversion = "2"\n\n[package.dependencies]\nJinja2 = ">=3.0"\n\n'
        '[[package]]\nname = "Jinja2"\nversion = "3.0"\n'
    )
    (tmp_path / "poetry.lock").write_text(text, encoding="utf-8")
    assert find_pin_line(tmp_path, "poetry.lock", "jinja2") == 9


def test_included_file_is_the_reported_location(tmp_path: Path) -> None:
    (tmp_path / "reqs").mkdir()
    (tmp_path / "reqs" / "base.txt").write_text("a==1\nyaml==1\n", encoding="utf-8")
    (tmp_path / "requirements.txt").write_text("-r reqs/base.txt\n", encoding="utf-8")
    yaml = discover_dependencies(tmp_path).dependencies[1]
    assert yaml.source_file == "reqs/base.txt"
    assert find_pin_line(tmp_path, yaml.source_file, "yaml") == 2


def test_sarif_paths_are_relative_to_the_repository(tmp_path: Path) -> None:
    # GitHub resolves paths from the repository root, also when a subfolder was scanned.
    (tmp_path / ".git").mkdir()
    project = tmp_path / "my services" / "api"
    project.mkdir(parents=True)
    finding = _finding()
    finding.dependency = Dependency("pkg", "1.0", DepKind.DIRECT, 1, source_file="uv.lock")
    finding.reachability.sites = [("app/a.py", 3)]
    result = json.loads(render_sarif(_report(finding), project, repository_root(project)))["runs"][
        0
    ]["results"][0]
    uri = result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    assert uri == "my%20services/api/uv.lock"
    related = result["relatedLocations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    assert related == "my%20services/api/app/a.py"


@pytest.mark.parametrize("name", ["requirements-latest.txt", "requirements-docker.txt"])
def test_runtime_files_are_not_mistaken_for_dev_files(tmp_path: Path, name: str) -> None:
    (tmp_path / "requirements.txt").write_text("a==1\n", encoding="utf-8")
    (tmp_path / name).write_text("yaml==1\n", encoding="utf-8")
    (tmp_path / "requirements-dev.txt").write_text("b==1\n", encoding="utf-8")
    found = discover_dependencies(tmp_path)
    assert {d.name for d in found.dependencies} == {"a", "yaml"}
    assert any("requirements-dev.txt" in w for w in found.warnings)


def test_two_pins_of_one_package_are_both_checked(tmp_path: Path) -> None:
    text = "a==1 ; python_version < '3.9'\na==2 ; python_version >= '3.9'\n"
    (tmp_path / "requirements.txt").write_text(text, encoding="utf-8")
    assert [d.version for d in discover_dependencies(tmp_path).dependencies] == ["1", "2"]


# ---- dates --------------------------------------------------------------------------------


@pytest.mark.parametrize("as_of", ["2023-9-01", "2023-13-01", "yesterday", "2999-01-01"])
def test_as_of_must_be_a_real_past_date(clients: Clients, tmp_path: Path, as_of: str) -> None:
    # KEV dates are compared as text, so "2023-9-01" used to let later entries through.
    with pytest.raises(ValueError, match="as-of"):
        scan(tmp_path, Settings(cache_dir=tmp_path), clients=clients, as_of=as_of)


def test_missing_score_for_a_recent_date_is_asked_again(tmp_path: Path) -> None:
    # Today's scores may not be out yet. "No score" for a recent date must not be kept for ever.
    now = [1_700_000_000.0]  # 2023-11-14
    calls = []

    def answer(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return httpx.Response(200, json={"data": []})

    http = httpx.Client(transport=httpx.MockTransport(answer))
    client = EpssClient(http, DiskCache(tmp_path, clock=lambda: now[0]))
    client.get_scores(["CVE-2020-1"], date="2023-11-14")
    now[0] += 24 * 3600
    client.get_scores(["CVE-2020-1"], date="2023-11-14")
    assert len(calls) == 2


def test_api_failure_is_a_clean_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    http = httpx.Client(transport=httpx.MockTransport(lambda _: httpx.Response(503)))
    cache = DiskCache(tmp_path / "c")
    down = Clients(OsvClient(http, cache), EpssClient(http, cache), KevClient(http, cache))
    monkeypatch.setattr("vulnrank.pipeline.default_clients", lambda _: down)
    (tmp_path / "requirements.txt").write_text("yaml==1\n", encoding="utf-8")
    result = CliRunner().invoke(app, ["scan", str(tmp_path)])
    assert result.exit_code == 2
    assert "503" in result.output


# ---- which version to install --------------------------------------------------------------


@pytest.mark.parametrize(
    ("installed", "fixes", "expected"),
    [
        ("4.0.1", ("3.2.18", "4.0.10", "4.1.7"), "upgrade pkg to >= 4.0.10"),
        ("3.2.1", ("4.1.7", "3.2.18", "4.0.10"), "upgrade pkg to >= 3.2.18"),
        ("5.0", ("3.2.18",), "no fixed version above 5.0 listed"),
        ("1.0", (), "no fix released"),
    ],
)
def test_fix_hint_never_suggests_a_downgrade(
    installed: str, fixes: tuple[str, ...], expected: str
) -> None:
    from vulnrank.output import fix_hint

    finding = _finding(version=installed)
    finding.advisory.fixed_versions = fixes
    assert fix_hint(rank([finding])[0]) == expected
