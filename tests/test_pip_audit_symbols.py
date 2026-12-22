from tests.conftest import FIXTURES, load_json
from vulnrank.clients.osv import to_advisory
from vulnrank.import_names import import_names_for
from vulnrank.sources.pip_audit import parse_output, skipped
from vulnrank.symbols import load_symbol_db, symbols_for


def test_pip_audit_dedupes_and_normalises() -> None:
    payload = load_json("pip_audit.json")
    vulns = parse_output(payload)
    ids = [v.id for v in vulns]
    assert len(ids) == len(set(ids)) == 5  # fixture contains two duplicated entries
    assert all(v.package == "jinja2" for v in vulns)
    assert "CVE-2024-22195" in next(v for v in vulns if v.id == "PYSEC-2026-1473").aliases


def test_pip_audit_accepts_bare_list_and_skips() -> None:
    payload = [
        {
            "name": "Flask",
            "version": "0.5",
            "vulns": [{"id": "PYSEC-2019-179", "fix_versions": ["1.0"]}],
        },
        {"name": "localpkg", "skip_reason": "Dependency not found on PyPI"},
    ]
    assert parse_output(payload)[0].package == "flask"
    assert skipped(payload) == [("localpkg", "Dependency not found on PyPI")]


def test_symbol_db_matches_on_alias() -> None:
    db = load_symbol_db()
    adv = to_advisory(load_json("osv_vuln_GHSA-8q59-q68h-6hv4.json"), "pyyaml")  # type: ignore[arg-type]
    syms = {s.qualname for s in symbols_for(adv, db)}
    assert "yaml.load" in syms and "yaml.full_load" in syms


def test_symbol_db_custom_file_and_package_check() -> None:
    db = load_symbol_db(FIXTURES / "symbols_extra.toml")
    adv = to_advisory(load_json("osv_vuln_GHSA-8q59-q68h-6hv4.json"), "pyyaml")  # type: ignore[arg-type]
    assert [s.qualname for s in symbols_for(adv, db)] == ["yaml.load"]
    adv.package = "other"
    assert symbols_for(adv, db) == ()


def test_osv_records_have_no_symbol_data() -> None:
    # Documents the finding that motivates symbols.toml.
    adv = to_advisory(load_json("osv_vuln_GHSA-8ghj-p4vj-mr35.json"), "pillow")  # type: ignore[arg-type]
    assert adv.symbols == ()


def test_import_names() -> None:
    assert import_names_for("PyYAML") == ("yaml", "_yaml")
    assert import_names_for("Pillow") == ("PIL",)
    assert import_names_for("some-new-lib") == ("some_new_lib",)
