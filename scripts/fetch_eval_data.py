"""Download the dated inputs the evaluation needs: EPSS CSVs and one KEV snapshot.

  data/raw/epss/epss_scores-<date>.csv.gz   every as_of date in the corpus (ranking input) and the
                                            first of each month 2024-01..2025-02 (follow-up labels)
  data/raw/kev/kev_<catalogVersion>.json    today's catalogue; `dateAdded` splits past from future

Files that exist are not downloaded again. About 1.5 MB per EPSS file.
Usage: uv run python scripts/fetch_eval_data.py
"""

from __future__ import annotations

import json
import time
from pathlib import Path

import httpx

from vulnrank.clients.epss import csv_path
from vulnrank.clients.kev import KEV_URL
from vulnrank.evaluation.corpus import load_corpus

EPSS_URL = "https://epss.empiricalsecurity.com/{name}"
EPSS_DIR = Path("data/raw/epss")
KEV_DIR = Path("data/raw/kev")
FOLLOW_UP = [f"{y}-{m:02}-01" for y in (2023, 2024, 2025) for m in range(1, 13)]


def main() -> None:
    as_of = sorted({r.as_of for r in load_corpus(Path("eval/corpus.toml")) if r.is_pinned})
    # Months after the earliest as_of, up to 12 months after the latest (all EPSS model v3).
    follow_up = [d for d in FOLLOW_UP if as_of[0] < d <= "2025-02-28"]
    EPSS_DIR.mkdir(parents=True, exist_ok=True)
    KEV_DIR.mkdir(parents=True, exist_ok=True)
    with httpx.Client(timeout=60, headers={"User-Agent": "vulnrank-eval"}) as client:
        for date in sorted({*as_of, *follow_up}):
            path = csv_path(EPSS_DIR, date)
            if path.exists():
                continue
            resp = client.get(EPSS_URL.format(name=path.name), follow_redirects=True)
            resp.raise_for_status()
            path.write_bytes(resp.content)
            print(f"{path.name} {len(resp.content) / 1e6:.1f} MB")
            time.sleep(1)
        if not list(KEV_DIR.glob("kev_*.json")):
            resp = client.get(KEV_URL, follow_redirects=True)
            resp.raise_for_status()
            payload = resp.json()
            path = KEV_DIR / f"kev_{payload['catalogVersion']}.json"
            path.write_text(json.dumps(payload), encoding="utf-8")
            print(f"{path.name} {payload['count']} entries")


if __name__ == "__main__":
    main()
