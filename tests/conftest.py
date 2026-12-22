"""Shared fixtures. All API tests run offline against recorded responses in tests/fixtures/api/
(recorded 2026-10-21 from the live OSV, FIRST EPSS, CISA KEV and NVD endpoints)."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path

import httpx
import pytest

from vulnrank.cache import DiskCache
from vulnrank.clients.epss import EpssClient
from vulnrank.clients.kev import KevClient
from vulnrank.clients.nvd import NvdClient
from vulnrank.clients.osv import OsvClient
from vulnrank.pipeline import Clients

FIXTURES = Path(__file__).parent / "fixtures"
API = FIXTURES / "api"
SAMPLE_PROJECT = FIXTURES / "sample_project"


def load_json(name: str) -> object:
    return json.loads((API / name).read_text(encoding="utf-8"))


def fixture_handler(request: httpx.Request) -> httpx.Response:
    """Fake API server that answers from tests/fixtures/api."""
    url = request.url
    if url.host == "api.osv.dev" and url.path == "/v1/querybatch":
        return httpx.Response(200, json=load_json("osv_querybatch.json"))
    if url.host == "api.osv.dev" and url.path.startswith("/v1/vulns/"):
        vid = url.path.rsplit("/", 1)[-1]
        path = API / f"osv_vuln_{vid}.json"
        if path.exists():
            return httpx.Response(200, json=json.loads(path.read_text(encoding="utf-8")))
        return httpx.Response(404, json={"code": 5, "message": "Bug not found."})
    if url.host == "api.first.org":
        wanted = set(url.params.get("cve", "").split(","))
        payload = load_json("epss_api.json")
        assert isinstance(payload, dict)
        payload = dict(payload, data=[r for r in payload["data"] if r["cve"] in wanted])
        return httpx.Response(200, json=payload)
    if url.host == "www.cisa.gov":
        return httpx.Response(200, json=load_json("kev_subset.json"))
    if url.host == "services.nvd.nist.gov":
        return httpx.Response(200, json=load_json("nvd_CVE-2020-14343.json"))
    return httpx.Response(599, text=f"unexpected request in test: {url}")


class Recorder:
    """Counts requests so tests can assert the cache prevented a second call."""

    def __init__(self, handler: Callable[[httpx.Request], httpx.Response]) -> None:
        self.handler = handler
        self.requests: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        return self.handler(request)


@pytest.fixture
def recorder() -> Recorder:
    return Recorder(fixture_handler)


@pytest.fixture
def http(recorder: Recorder) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(recorder))


@pytest.fixture
def cache(tmp_path: Path) -> DiskCache:
    return DiskCache(tmp_path / "cache")


@pytest.fixture
def clients(http: httpx.Client, cache: DiskCache) -> Clients:
    return Clients(
        osv=OsvClient(http, cache),
        epss=EpssClient(http, cache),
        kev=KevClient(http, cache),
        nvd=NvdClient(http, cache, min_interval=0.0),
    )
