"""NVD CVE API 2.0 client, used only as a CVSS fallback when OSV has no vector. PLUMBING.

Endpoint verified live 2026-10-21:
  GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2020-14343
  -> vulnerabilities[0].cve.metrics.{cvssMetricV40, cvssMetricV31, cvssMetricV30, cvssMetricV2}[]
     each with cvssData.vectorString and cvssData.baseScore, plus "type": "Primary"|"Secondary".
Auth: optional API key sent in the `apiKey` request header (header name seen in the API's CORS
allow-list). Rate limits: commonly cited as 5 requests / 30 s without a key and 50 / 30 s with
one -- UNVERIFIED, check https://nvd.nist.gov/developers/start-here before relying on it.
NVD has had large analysis backlogs since 2024, so many recent CVEs have no NVD score at all.
"""

from __future__ import annotations

import time
from typing import Any

import httpx

from vulnrank.cache import DiskCache
from vulnrank.clients import OfflineError
from vulnrank.models import Severity, SeverityKind

_METRIC_KEYS = (
    ("cvssMetricV40", SeverityKind.CVSS_V4),
    ("cvssMetricV31", SeverityKind.CVSS_V3),
    ("cvssMetricV30", SeverityKind.CVSS_V3),
    ("cvssMetricV2", SeverityKind.CVSS_V2),
)


def parse_cve(payload: dict[str, Any]) -> tuple[Severity, ...]:
    vulns = payload.get("vulnerabilities") or []
    if not vulns:
        return ()
    metrics = vulns[0].get("cve", {}).get("metrics", {}) or {}
    out: list[Severity] = []
    for key, kind in _METRIC_KEYS:
        entries = metrics.get(key) or []
        # Prefer NVD's own ("Primary") assessment over CNA-supplied ("Secondary") ones.
        entries = sorted(entries, key=lambda e: e.get("type") != "Primary")
        if entries:
            data = entries[0].get("cvssData", {})
            score = data.get("baseScore")
            out.append(
                Severity(
                    kind=kind,
                    vector=data.get("vectorString"),
                    base_score=float(score) if score is not None else None,
                    label=data.get("baseSeverity") or entries[0].get("baseSeverity"),
                )
            )
    return tuple(out)


class NvdClient:
    def __init__(
        self,
        http: httpx.Client,
        cache: DiskCache,
        api_url: str = "https://services.nvd.nist.gov/rest/json/cves/2.0",
        api_key: str | None = None,
        ttl: int = 7 * 24 * 3600,
        offline: bool = False,
        min_interval: float | None = None,
    ) -> None:
        self.http = http
        self.cache = cache
        self.api_url = api_url
        self.api_key = api_key
        self.ttl = ttl
        self.offline = offline
        # Conservative spacing between live calls; see the rate-limit note above.
        self.min_interval = min_interval if min_interval is not None else (0.7 if api_key else 6.5)
        self._last_call = 0.0

    def get_severities(self, cve: str) -> tuple[Severity, ...]:
        cached = self.cache.get("nvd", cve, None if self.offline else self.ttl)
        if cached is None:
            if self.offline:
                raise OfflineError(f"NVD record {cve} not cached and offline mode is on")
            wait = self.min_interval - (time.monotonic() - self._last_call)
            if wait > 0:
                time.sleep(wait)
            headers = {"apiKey": self.api_key} if self.api_key else {}
            resp = self.http.get(self.api_url, params={"cveId": cve}, headers=headers)
            self._last_call = time.monotonic()
            resp.raise_for_status()
            cached = resp.json()
            self.cache.set("nvd", cve, cached)
        return parse_cve(cached)
