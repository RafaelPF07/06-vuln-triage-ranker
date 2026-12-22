"""CISA Known Exploited Vulnerabilities catalogue client. PLUMBING.

Verified 2026-10-21 by downloading the feed:
  JSON: https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
  CSV:  https://www.cisa.gov/sites/default/files/csv/known_exploited_vulnerabilities.csv
Top level: title, catalogVersion, dateReleased, count, vulnerabilities[].
Entry fields: cveID, vendorProject, product, vulnerabilityName, dateAdded, shortDescription,
requiredAction, dueDate, knownRansomwareCampaignUse, notes, cwes (newer entries also carry
forensicTriage). Catalogue version 2026.10.20 had 1,754 entries.
Free, no key. The feed is ~1-2 MB; fetch it at most once per TTL.
"""

from __future__ import annotations

from typing import Any

import httpx

from vulnrank.cache import DiskCache
from vulnrank.clients import OfflineError
from vulnrank.models import KevEntry

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


def parse_feed(payload: dict[str, Any]) -> dict[str, KevEntry]:
    out: dict[str, KevEntry] = {}
    for v in payload.get("vulnerabilities", []) or []:
        out[v["cveID"]] = KevEntry(
            cve=v["cveID"],
            vendor_project=v.get("vendorProject", ""),
            product=v.get("product", ""),
            name=v.get("vulnerabilityName", ""),
            date_added=v.get("dateAdded", ""),
            due_date=v.get("dueDate", ""),
            known_ransomware=v.get("knownRansomwareCampaignUse", "Unknown"),
            cwes=tuple(v.get("cwes", []) or []),
        )
    return out


class KevClient:
    def __init__(
        self,
        http: httpx.Client,
        cache: DiskCache,
        url: str = KEV_URL,
        ttl: int = 12 * 3600,
        offline: bool = False,
    ) -> None:
        self.http = http
        self.cache = cache
        self.url = url
        self.ttl = ttl
        self.offline = offline
        self._index: dict[str, KevEntry] | None = None

    def catalogue(self) -> dict[str, KevEntry]:
        if self._index is None:
            payload = self.cache.get("kev", self.url, None if self.offline else self.ttl)
            if payload is None:
                if self.offline:
                    raise OfflineError("KEV feed not cached and offline mode is on")
                resp = self.http.get(self.url)
                resp.raise_for_status()
                payload = resp.json()
                self.cache.set("kev", self.url, payload)
            self._index = parse_feed(payload)
        return self._index

    def lookup(self, cve: str, as_of: str | None = None) -> KevEntry | None:
        """KEV entry for a CVE. With as_of (YYYY-MM-DD), ignore entries added after that date.

        as_of matters for evaluation: a repo pinned to 2023-01-01 must not "know" about KEV
        additions from 2024, or the evaluation leaks the future (look-ahead bias).
        """
        entry = self.catalogue().get(cve)
        if entry and as_of and entry.date_added > as_of:
            return None
        return entry
