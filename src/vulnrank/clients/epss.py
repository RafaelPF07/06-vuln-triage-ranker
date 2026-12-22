"""FIRST EPSS client. PLUMBING.

Verified 2026-10-21 (https://www.first.org/epss/api and live calls):
  GET https://api.first.org/data/v1/epss?cve=CVE-A,CVE-B
      -> {"status": "OK", "total", "offset", "limit": 100, "data": [{"cve", "epss", "percentile", "date"}]}
      epss and percentile are *strings* such as "0.059840000".
  Bulk daily CSV: https://epss.cyentia.com/epss_scores-YYYY-MM-DD.csv.gz (per the FIRST API page);
      "current" alias https://epss.empiricalsecurity.com/epss_scores-current.csv.gz also returned 200.
      First line is a comment: "#model_version:v2026.06.15,score_date:2026-10-20T12:03:06Z",
      then header "cve,epss,percentile". About 390k rows.
Rate limits: not documented on the API page (unverified). Free, no key.
For evaluation runs use the dated CSV for the date the repo commit is pinned to (see CLAUDE.md).
"""

from __future__ import annotations

import csv
import gzip
import io
from collections.abc import Iterable
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx

from vulnrank.cache import DiskCache
from vulnrank.clients import OfflineError
from vulnrank.models import EpssScore

SETTLED_DAYS = 7  # by then the scores of a day are published
API_CHUNK = 100  # the API pages at limit=100 by default


def parse_api_response(payload: dict[str, object]) -> list[EpssScore]:
    rows = payload.get("data") or []
    assert isinstance(rows, list)
    return [
        EpssScore(
            cve=str(r["cve"]),
            epss=float(r["epss"]),
            percentile=float(r["percentile"]),
            date=str(r.get("date", "")),
        )
        for r in rows
    ]


def parse_csv(data: bytes) -> dict[str, EpssScore]:
    """Parse the bulk CSV (gzipped or plain bytes)."""
    if data[:2] == b"\x1f\x8b":
        data = gzip.decompress(data)
    text = data.decode("utf-8")
    model_version: str | None = None
    score_date = ""
    lines = text.splitlines()
    if lines and lines[0].startswith("#"):
        meta = dict(part.split(":", 1) for part in lines[0].lstrip("#").split(",") if ":" in part)
        model_version = meta.get("model_version")
        score_date = meta.get("score_date", "")[:10]
        lines = lines[1:]
    out: dict[str, EpssScore] = {}
    for row in csv.DictReader(io.StringIO("\n".join(lines))):
        out[row["cve"]] = EpssScore(
            cve=row["cve"],
            epss=float(row["epss"]),
            percentile=float(row["percentile"]),
            date=score_date,
            model_version=model_version,
        )
    return out


def csv_path(folder: Path, date: str) -> Path:
    return Path(folder) / f"epss_scores-{date}.csv.gz"


def read_csv_scores(path: Path, wanted: set[str]) -> dict[str, EpssScore]:
    """Only the wanted rows of a bulk CSV, streamed: a full file is about 230k rows or more."""
    out: dict[str, EpssScore] = {}
    with gzip.open(path, "rt", encoding="utf-8") as fh:
        meta: dict[str, str] = {}
        for line in fh:
            if line.startswith("#"):
                meta = dict(p.split(":", 1) for p in line[1:].strip().split(",") if ":" in p)
                continue
            cve, _, rest = line.partition(",")
            if cve not in wanted:
                continue
            epss, percentile = rest.split(",")[:2]
            out[cve] = EpssScore(
                cve,
                float(epss),
                float(percentile),
                meta.get("score_date", "")[:10],
                meta.get("model_version"),
            )
    return out


class EpssClient:
    def __init__(
        self,
        http: httpx.Client,
        cache: DiskCache,
        api_url: str = "https://api.first.org/data/v1/epss",
        ttl: int = 12 * 3600,
        offline: bool = False,
        csv_dir: Path | None = None,
    ) -> None:
        self.http = http
        self.cache = cache
        self.api_url = api_url
        self.ttl = ttl
        self.offline = offline
        self.csv_dir = csv_dir

    def get_scores(self, cves: Iterable[str], date: str | None = None) -> dict[str, EpssScore]:
        """Scores for the given CVEs. CVEs EPSS has not scored are simply absent."""
        wanted = sorted({c for c in cves if c.startswith("CVE-")})
        if date and self.csv_dir:
            path = csv_path(self.csv_dir, date)
            if path.exists():
                scores = read_csv_scores(path, set(wanted))
                wrong = {s.date for s in scores.values()} - {date}
                if wrong:  # a misnamed file would leak later scores into an as-of ranking
                    raise ValueError(f"{path.name} holds scores of {', '.join(sorted(wrong))}")
                return scores
        out: dict[str, EpssScore] = {}
        # Historical scores never change, but those of a recent day may simply not be out yet.
        settled = datetime.fromtimestamp(self.cache.now(), UTC) - timedelta(days=SETTLED_DAYS)
        history = date is not None and date < settled.date().isoformat()
        ttl = None if (self.offline or history) else self.ttl
        missing: list[str] = []
        for cve in wanted:
            cached = self.cache.get("epss", f"{date or 'latest'}:{cve}", ttl)
            if cached is None:
                missing.append(cve)
            elif cached:  # {} marks "EPSS has no score", cached so we don't ask again
                out[cve] = EpssScore(**cached)
        if missing and self.offline:
            raise OfflineError(f"{len(missing)} EPSS scores not cached and offline mode is on")
        for start in range(0, len(missing), API_CHUNK):
            chunk = missing[start : start + API_CHUNK]
            params = {"cve": ",".join(chunk)}
            if date:
                params["date"] = date
            resp = self.http.get(self.api_url, params=params)
            resp.raise_for_status()
            got = {s.cve: s for s in parse_api_response(resp.json())}
            for cve in chunk:
                s = got.get(cve)
                self.cache.set(
                    "epss",
                    f"{date or 'latest'}:{cve}",
                    {"cve": s.cve, "epss": s.epss, "percentile": s.percentile, "date": s.date}
                    if s
                    else {},
                )
                if s:
                    out[cve] = s
        return out

    @staticmethod
    def load_csv_file(path: Path) -> dict[str, EpssScore]:
        return parse_csv(Path(path).read_bytes())
