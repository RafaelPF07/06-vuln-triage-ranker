"""Pipeline + formatters end to end on the sample project, using recorded API responses."""

import json
from pathlib import Path

import jsonschema
import pytest
from typer.testing import CliRunner

from tests.conftest import API, FIXTURES, SAMPLE_PROJECT
from vulnrank.baseline import rank_by_cvss
from vulnrank.cli import app
from vulnrank.config import Settings
from vulnrank.models import Reachability, Report
from vulnrank.output.json_out import render_json
from vulnrank.output.markdown import render_markdown
from vulnrank.output.sarif import find_pin_line, render_sarif
from vulnrank.output.table import render_table
from vulnrank.pipeline import Clients, collect_findings, scan


@pytest.fixture
def report(clients: Clients, tmp_path: Path) -> Report:
    return scan(SAMPLE_PROJECT, Settings(cache_dir=tmp_path), clients=clients)


def test_scan_finds_all_fixture_advisories(report: Report) -> None:
    ids = {sf.finding.advisory.id for sf in report.findings}
    assert ids == {
        "GHSA-8q59-q68h-6hv4",
        "GHSA-8ghj-p4vj-mr35",
        "GHSA-j7hp-h8jx-5ppr",
        "GHSA-h5c8-rqwp-cp95",
    }
    assert report.dependencies_scanned == 3
    assert [sf.rank for sf in report.findings] == [1, 2, 3, 4]


def test_scan_enrichment(report: Report) -> None:
    by_id = {sf.finding.advisory.id: sf.finding for sf in report.findings}
    webp = by_id["GHSA-j7hp-h8jx-5ppr"]
    assert webp.kev is not None
    assert webp.epss is not None and webp.epss.epss > 0.99
    yaml_f = by_id["GHSA-8q59-q68h-6hv4"]
    assert yaml_f.kev is None
    assert "yaml.load" in {s.qualname for s in yaml_f.advisory.symbols}
    assert yaml_f.dependency.import_names == ("yaml", "_yaml")


def test_scan_ranks_and_explains(report: Report) -> None:
    assert report.ranking == "vulnrank" and report.warnings == []
    first = report.findings[0]
    assert first.finding.advisory.id == "GHSA-j7hp-h8jx-5ppr"  # the KEV entry
    by_package = {sf.finding.dependency.key: sf.finding.reachability for sf in report.findings}
    assert by_package["pyyaml"].paths[0] == [
        "sampleapp.cli.main",
        "sampleapp.config.load_config",
        "sampleapp.config._parse",
        "yaml.load",
    ]
    assert by_package["pillow"].status is Reachability.IMPORTED
    assert by_package["jinja2"].status is Reachability.NOT_IMPORTED
    assert any("plugins.py" in c for c in by_package["jinja2"].caveats)


def test_pip_audit_json_input(clients: Clients, tmp_path: Path) -> None:
    proj = tmp_path / "p"
    proj.mkdir()
    (proj / "requirements.txt").write_text("jinja2==3.1.2\n", encoding="utf-8")
    pa = tmp_path / "pa.json"
    pa.write_text(json.dumps({"dependencies": [{"name": "jinja2", "version": "3.1.2",
        "vulns": [{"id": "GHSA-h5c8-rqwp-cp95", "fix_versions": ["3.1.3"], "aliases": []}]}]}), encoding="utf-8")  # fmt: skip
    rep = scan(
        proj, Settings(cache_dir=tmp_path), clients=clients, pip_audit_json=pa, reachability=False
    )
    assert [sf.finding.advisory.id for sf in rep.findings] == ["GHSA-h5c8-rqwp-cp95"]


def test_as_of_hides_kev(clients: Clients) -> None:
    from vulnrank.models import Dependency

    deps = [
        Dependency("pyyaml", "5.3"),
        Dependency("pillow", "9.5.0"),
        Dependency("jinja2", "3.1.2"),
    ]
    fs = collect_findings(deps, clients, as_of="2020-01-01")
    assert fs and all(f.kev is None for f in fs)


def test_baseline_orders_by_cvss_with_missing_last(report: Report) -> None:
    findings = [sf.finding for sf in report.findings]
    ranked = rank_by_cvss(findings)
    scores = [sf.finding.cvss_score or -1 for sf in ranked]
    assert scores == sorted(scores, reverse=True)


def test_markdown_and_json(report: Report) -> None:
    md = render_markdown(report)
    assert md.startswith("# vulnrank report")
    assert "GHSA-8q59-q68h-6hv4" in md and "| # |" in md
    obj = json.loads(render_json(report))
    assert obj["schema_version"] == 1
    assert len(obj["findings"]) == 4
    assert {"rank", "score", "kev", "epss", "reachability", "explanation"} <= set(
        obj["findings"][0]
    )


def test_table_renders(report: Report) -> None:
    from io import StringIO

    from rich.console import Console

    buf = StringIO()
    render_table(report, console=Console(file=buf, width=200))
    assert "GHSA-j7hp-h8jx-5ppr" in buf.getvalue()


def test_sarif_validates_against_oasis_schema(report: Report) -> None:
    sarif = json.loads(render_sarif(report, project_root=SAMPLE_PROJECT))
    schema = json.loads((FIXTURES / "sarif-schema-2.1.0.json").read_text(encoding="utf-8"))
    jsonschema.Draft4Validator(schema).validate(sarif)
    run = sarif["runs"][0]
    assert sarif["version"] == "2.1.0"
    assert len(run["results"]) == 4
    rule_ids = {r["id"] for r in run["tool"]["driver"]["rules"]}
    assert all(res["ruleId"] in rule_ids for res in run["results"])
    yaml_res = next(r for r in run["results"] if r["ruleId"] == "GHSA-8q59-q68h-6hv4")
    loc = yaml_res["locations"][0]["physicalLocation"]
    assert loc["artifactLocation"]["uri"] == "requirements.txt"
    assert loc["region"]["startLine"] == 2
    kev_res = next(r for r in run["results"] if r["ruleId"] == "GHSA-j7hp-h8jx-5ppr")
    assert kev_res["level"] == "error"
    for rule in run["tool"]["driver"]["rules"]:
        sev = rule["properties"].get("security-severity")
        assert sev is None or 0.0 < float(sev) <= 10.0


def test_find_pin_line_variants(tmp_path: Path) -> None:
    (tmp_path / "requirements.txt").write_text("# c\nPy_YAML==5.3\n", encoding="utf-8")
    assert find_pin_line(tmp_path, "requirements.txt", "py-yaml") == 2
    assert find_pin_line(tmp_path, "missing.txt", "x") == 1


def test_cli_help_and_deps() -> None:
    runner = CliRunner()
    assert runner.invoke(app, ["--help"]).exit_code == 0
    res = runner.invoke(app, ["deps", str(FIXTURES / "lockfiles" / "uv_project")])
    assert res.exit_code == 0, res.output
    assert "source: uv.lock" in res.output
    assert "markupsafe==2.0.1  transitive depth=3" in res.output


def test_cli_scan_offline_cold_cache_fails(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("VULNRANK_CACHE_DIR", str(tmp_path / "empty"))
    monkeypatch.chdir(tmp_path)
    res = CliRunner().invoke(app, ["scan", str(SAMPLE_PROJECT), "--offline", "--no-reachability"])
    assert res.exit_code == 2  # a clean message, not a traceback
    assert "offline" in res.output
    monkeypatch.delenv("VULNRANK_OFFLINE", raising=False)


def test_fixture_api_files_exist() -> None:
    assert (API / "osv_querybatch.json").exists()
