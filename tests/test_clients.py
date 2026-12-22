from pathlib import Path

import httpx
import pytest

from tests.conftest import API, Recorder, load_json
from vulnrank.cache import DiskCache
from vulnrank.clients import OfflineError
from vulnrank.clients.epss import EpssClient, parse_csv
from vulnrank.clients.kev import KevClient, parse_feed
from vulnrank.clients.nvd import parse_cve
from vulnrank.clients.osv import OsvClient, fixed_versions, merge_advisories, to_advisory
from vulnrank.models import Dependency, SeverityKind
from vulnrank.pipeline import Clients

DEPS = [Dependency("pyyaml", "5.3"), Dependency("pillow", "9.5.0"), Dependency("jinja2", "3.1.2")]


# ---- OSV -------------------------------------------------------------------------------------


def test_osv_query_batch_maps_results_in_order(clients: Clients) -> None:
    out = clients.osv.query_batch(DEPS)
    assert out["pyyaml==5.3"] == ["GHSA-8q59-q68h-6hv4"]
    assert out["pillow==9.5.0"] == ["GHSA-8ghj-p4vj-mr35", "GHSA-j7hp-h8jx-5ppr"]
    assert out["jinja2==3.1.2"] == ["GHSA-h5c8-rqwp-cp95"]


def test_osv_vuln_is_cached(clients: Clients, recorder: Recorder) -> None:
    clients.osv.get_vuln("GHSA-8q59-q68h-6hv4")
    clients.osv.get_vuln("GHSA-8q59-q68h-6hv4")
    assert len(recorder.requests) == 1


def test_osv_pagination_follows_tokens(cache: DiskCache) -> None:
    pages = iter(
        [
            {"results": [{"vulns": [{"id": "A"}], "next_page_token": "t1"}, {"vulns": []}]},
            {"results": [{"vulns": [{"id": "B"}]}]},
        ]
    )
    bodies: list[bytes] = []

    def handler(req: httpx.Request) -> httpx.Response:
        bodies.append(req.content)
        return httpx.Response(200, json=next(pages))

    osv = OsvClient(httpx.Client(transport=httpx.MockTransport(handler)), cache)
    out = osv.query_batch([Dependency("a", "1"), Dependency("b", "1")])
    assert out == {"a==1": ["A", "B"], "b==1": []}
    assert b'"page_token":"t1"' in bodies[1].replace(b" ", b"")


def test_to_advisory_parses_cvss_and_fix() -> None:
    rec = load_json("osv_vuln_GHSA-8q59-q68h-6hv4.json")
    assert isinstance(rec, dict)
    adv = to_advisory(rec, "PyYAML")
    assert adv.package == "pyyaml"
    assert adv.fixed_versions == ("5.4",)
    assert "CVE-2020-14343" in adv.cve_ids
    best = adv.best_cvss()
    assert best is not None and best.kind is SeverityKind.CVSS_V4
    assert best.base_score == pytest.approx(9.3)
    assert any(
        s.kind is SeverityKind.CVSS_V3 and s.base_score == pytest.approx(9.8)
        for s in adv.severities
    )


def test_multi_ecosystem_record_uses_only_pypi_entry() -> None:
    rec = load_json("osv_vuln_GHSA-j7hp-h8jx-5ppr.json")
    assert isinstance(rec, dict)
    fixes = fixed_versions(rec, "pillow")
    assert fixes and all(not f.startswith(("0.", "22.", "2.88")) for f in fixes)


def test_git_ranges_are_not_fix_versions() -> None:
    rec = {
        "id": "X",
        "affected": [
            {
                "package": {"name": "pillow", "ecosystem": "PyPI"},
                "ranges": [
                    {
                        "type": "GIT",
                        "events": [
                            {"introduced": "0"},
                            {"fixed": "1fe1bb49c452b0318cad12ea9d97c3bef188e9a7"},
                        ],
                    },
                    {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "10.0.0"}]},
                ],
            }
        ],
    }
    assert fixed_versions(rec, "pillow") == ("10.0.0",)


def test_merge_advisories_unions_aliases() -> None:
    a = to_advisory(load_json("osv_vuln_GHSA-8q59-q68h-6hv4.json"), "pyyaml")  # type: ignore[arg-type]
    b = to_advisory(
        {"id": "PYSEC-2021-142", "aliases": ["CVE-2020-14343", "GHSA-8q59-q68h-6hv4"],
         "affected": [{"package": {"name": "pyyaml", "ecosystem": "PyPI"},
                       "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "5.4"}]}]}]},
        "pyyaml",
    )  # fmt: skip
    m = merge_advisories([b, a])
    assert m.id == "GHSA-8q59-q68h-6hv4"
    assert set(m.aliases) == {"PYSEC-2021-142", "CVE-2020-14343"}
    assert m.fixed_versions == ("5.4",)


def test_osv_offline_cold_cache_raises(cache: DiskCache) -> None:
    osv = OsvClient(
        httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(500))),
        cache,
        offline=True,
    )
    with pytest.raises(OfflineError):
        osv.get_vuln("GHSA-8q59-q68h-6hv4")


# ---- EPSS ------------------------------------------------------------------------------------


def test_epss_api(clients: Clients, recorder: Recorder) -> None:
    scores = clients.epss.get_scores(["CVE-2023-4863", "CVE-2020-14343", "GHSA-not-a-cve"])
    assert scores["CVE-2023-4863"].epss == pytest.approx(0.99979)
    assert scores["CVE-2020-14343"].percentile == pytest.approx(0.9324)
    n = len(recorder.requests)
    clients.epss.get_scores(["CVE-2023-4863"])
    assert len(recorder.requests) == n  # cached


def test_epss_unscored_cve_is_absent_and_cached(clients: Clients, recorder: Recorder) -> None:
    assert clients.epss.get_scores(["CVE-2099-0001"]) == {}
    n = len(recorder.requests)
    assert clients.epss.get_scores(["CVE-2099-0001"]) == {}
    assert len(recorder.requests) == n


def test_epss_csv_gz() -> None:
    scores = parse_csv((API / "epss_scores_sample.csv.gz").read_bytes())
    assert len(scores) == 4
    s = scores["CVE-2023-44271"]
    assert s.epss == pytest.approx(0.01348)
    assert s.model_version == "v2026.06.15"
    assert s.date == "2026-10-20"


def test_epss_load_csv_file(tmp_path: Path) -> None:
    p = tmp_path / "e.csv"
    p.write_text("cve,epss,percentile\nCVE-2020-1,0.5,0.9\n", encoding="utf-8")
    assert EpssClient.load_csv_file(p)["CVE-2020-1"].percentile == 0.9


# ---- KEV -------------------------------------------------------------------------------------


def test_kev_parse_and_lookup(clients: Clients) -> None:
    entry = clients.kev.lookup("CVE-2023-4863")
    assert entry is not None and entry.date_added
    assert clients.kev.lookup("CVE-2020-14343") is None


def test_kev_as_of_hides_future_additions(clients: Clients) -> None:
    entry = clients.kev.lookup("CVE-2023-4863")
    assert entry is not None
    assert clients.kev.lookup("CVE-2023-4863", as_of="2020-01-01") is None
    assert clients.kev.lookup("CVE-2023-4863", as_of=entry.date_added) is not None


def test_kev_feed_fields() -> None:
    feed = parse_feed(load_json("kev_subset.json"))  # type: ignore[arg-type]
    assert set(feed) == {"CVE-2023-4863", "CVE-2025-3248", "CVE-2024-3400"}
    assert feed["CVE-2025-3248"].product


def test_kev_fetched_once(http: httpx.Client, cache: DiskCache, recorder: Recorder) -> None:
    k = KevClient(http, cache)
    k.lookup("CVE-1")
    KevClient(http, cache).lookup("CVE-2")
    assert len(recorder.requests) == 1


# ---- NVD -------------------------------------------------------------------------------------


def test_nvd_parse() -> None:
    sevs = parse_cve(load_json("nvd_CVE-2020-14343.json"))  # type: ignore[arg-type]
    v31 = [s for s in sevs if s.kind is SeverityKind.CVSS_V3]
    assert v31 and v31[0].base_score == 9.8


def test_nvd_client(clients: Clients) -> None:
    assert clients.nvd is not None
    assert clients.nvd.get_severities("CVE-2020-14343")
