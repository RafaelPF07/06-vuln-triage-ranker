"""Download the dated inputs the evaluation needs: EPSS CSVs and one KEV snapshot.

  data/raw/epss/epss_scores-<date>.csv.gz   every as_of date in the corpus (ranking input) and the
                                            monthly follow-up dates 2024-03..2025-02 (labels)
  data/raw/kev/kev_<catalogVersion>.json    today's catalogue; `dateAdded` splits past from future

Files that exist are not downloaded again. About 1.5 MB per EPSS file.
Usage: uv run python scripts/fetch_eval_data.py
"""

from __future__ import annotations

import json
import time
from pathlib import Path

import httpx
from eval_data import EPSS_DIR, FOLLOW_UP, KEV_DIR

from vulnrank.clients.epss import csv_path
from vulnrank.clients.kev import KEV_URL
from vulnrank.evaluation.corpus import load_corpus

EPSS_URL = "https://epss.empiricalsecurity.com/{name}"


def main() -> None:
    as_of = sorted({r.as_of for r in load_corpus(Path("eval/corpus.toml")) if r.is_pinned})
    EPSS_DIR.mkdir(parents=True, exist_ok=True)
    KEV_DIR.mkdir(parents=True, exist_ok=True)
    with httpx.Client(timeout=60, headers={"User-Agent": "vulnrank-eval"}) as client:
        for date in sorted({*as_of, *FOLLOW_UP}):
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
