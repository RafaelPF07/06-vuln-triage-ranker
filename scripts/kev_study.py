"""SECOND STUDY, post-hoc: where was each later-exploited flaw in the list the day before CISA said
so? The rule is ADR-010, committed before any outcome was computed.

The first study labels findings with later EPSS scores, which favours EPSS. This one uses only
additions to the CISA KEV catalogue. For each repo snapshot and each KEV entry added after the
snapshot's commit date that matches one of its findings:

  ranking day  the day before the KEV entry
  list         findings whose advisory was published by then, with that day's EPSS and KEV
  outcome      place of the finding, and place / length of the list

The committed run used an earlier day only where a repo got no score at all. It then turned out that
EPSS published an incomplete file on 2023-09-12, the ranking day of one CVE. "variants" shows the
same study without any fallback, and with each missing score taken from the day before.

Results are averaged within a CVE first, then over CVEs, because one CVE hits many repos.
Needs data/processed/eval*, data/raw/kev and the EPSS API (or cached answers).
Writes eval/kev_study.json. Usage: uv run python scripts/kev_study.py
"""

from __future__ import annotations

import json
from collections.abc import Callable, Sequence
from dataclasses import replace
from datetime import date, timedelta
from pathlib import Path
from typing import Any

import numpy as np
from eval_data import EPSS_DIR, KEV_DIR, SCENARIOS, Item, load_items
from exploratory import NO_REACH, with_weights

from vulnrank.baseline import rank_by_cvss, rank_by_epss
from vulnrank.clients.epss import EpssClient
from vulnrank.clients.kev import parse_feed
from vulnrank.config import load_settings
from vulnrank.models import EpssScore, Finding, KevEntry, ScoredFinding
from vulnrank.pipeline import default_clients
from vulnrank.scoring import rank

MIN_CVES_FOR_INTERVAL = 5
RESAMPLES, SEED = 10_000, 20240301
RANKERS: dict[str, Callable[[Sequence[Finding]], list[ScoredFinding]]] = {
    "vulnrank": rank,
    "cvss": rank_by_cvss,
    "epss": rank_by_epss,
    "vulnrank without reachability": with_weights(NO_REACH),
}


def day_before(day: str) -> str:
    return (date.fromisoformat(day) - timedelta(days=1)).isoformat()


def as_of(
    items: Sequence[Item], day: str, kev: dict[str, KevEntry], scores: dict[str, EpssScore]
) -> list[tuple[Item, Finding]]:
    """The findings a team could have seen on `day`, with that day's EPSS and KEV."""
    out = []
    for item in items:
        if item.published > day:
            continue
        own = [scores[c] for c in item.cves if c in scores]
        listed = [kev[c] for c in item.cves if c in kev and kev[c].date_added <= day]
        finding = replace(
            item.finding,
            epss=max(own, key=lambda s: s.epss, default=None),
            kev=listed[0] if listed else None,
        )
        out.append((item, finding))
    return out


def place(pairs: Sequence[tuple[Item, Finding]], cve: str, ranker: str) -> int:
    """Best place of a finding with this CVE."""
    hits = {id(f) for item, f in pairs if cve in item.cves}
    ranked = RANKERS[ranker]([f for _, f in pairs])
    return next(s.rank for s in ranked if id(s.finding) in hits)


def summarise(events: list[dict[str, Any]], measure: str) -> dict[str, Any]:
    cves = sorted({e["cve"] for e in events})
    out: dict[str, Any] = {}
    draws = np.random.default_rng(SEED).integers(0, len(cves), size=(RESAMPLES, len(cves)))
    per_cve = {}
    for name in (*RANKERS, "random"):
        per_cve[name] = np.array(
            [np.mean([e[measure][name] for e in events if e["cve"] == c]) for c in cves]
        )
        out[name] = {"mean": round(float(per_cve[name].mean()), 4)}
    for name, values in per_cve.items():
        diff = per_cve["vulnrank"] - values
        out[name]["vulnrank minus this"] = round(float(diff.mean()), 4)
        if len(cves) >= MIN_CVES_FOR_INTERVAL:
            for key, data in (("ci", values), ("difference_ci", diff)):
                bounds = np.percentile(data[draws].mean(axis=1), [2.5, 97.5])
                out[name][key] = [round(float(b), 4) for b in bounds]
    return out


def lookup(client: EpssClient, cves: set[str], day: str, gaps: str) -> dict[str, EpssScore]:
    """That day's scores. gaps: "as committed", "no fallback" or "filled per CVE"."""
    scores = client.get_scores(cves, date=day)
    if gaps == "filled per CVE" or (gaps == "as committed" and not scores):
        return client.get_scores(cves, date=day_before(day)) | scores
    return scores


def study(gaps: str) -> dict[str, Any]:
    (kev_file,) = KEV_DIR.glob("kev_*.json")
    kev = parse_feed(json.loads(kev_file.read_text(encoding="utf-8")))
    epss = default_clients(replace(load_settings(), epss_csv_dir=EPSS_DIR)).epss
    events: list[dict[str, Any]] = []
    too_late: list[dict[str, str]] = []
    for scenario, folder in SCENARIOS.items():
        items, _ = load_items(scenario)
        for path in sorted(folder.glob("*.json")):
            repo = json.loads(path.read_text(encoding="utf-8"))["repo"]
            own = [i for i in items if i.repo == repo["name"]]
            committed = repo["commit_date"] or repo["as_of"]
            for cve in sorted({c for i in own for c in i.cves}):
                if cve not in kev or kev[cve].date_added <= committed:
                    continue
                day = day_before(kev[cve].date_added)
                base = {"cve": cve, "kev_added": kev[cve].date_added, "commit": committed}
                if min(i.published for i in own if cve in i.cves) > day:
                    too_late.append(base)
                    continue
                wanted = {c for i in own for c in i.cves}
                scores = lookup(epss, wanted, day, gaps)
                pairs = as_of(own, day, kev, scores)
                n = len(pairs)
                places: dict[str, float] = {r: place(pairs, cve, r) for r in RANKERS}
                places["random"] = (n + 1) / 2
                before = scores.get(cve)
                events.append(
                    base
                    | {
                        "scenario": scenario,
                        "findings": n,
                        "epss_the_day_before": before.epss if before else None,
                        "place": places,
                        "share": {r: p / n for r, p in places.items()},
                    }
                )
    cves = sorted({e["cve"] for e in events})
    result: dict[str, Any] = {
        "events": len(events),
        "cves": len(cves),
        "excluded_advisory_published_too_late": {
            "events": len(too_late),
            "cves": sorted({e["cve"] for e in too_late}),
        },
    }
    if events:
        result["share_of_list"] = summarise(events, "share")
        result["place"] = summarise(events, "place")
        result["per_cve"] = {
            c: {
                "kev_added": kev[c].date_added,
                "snapshots": sum(e["cve"] == c for e in events),
                "median_findings": float(
                    np.median([e["findings"] for e in events if e["cve"] == c])
                ),
                "epss_the_day_before": next(
                    e["epss_the_day_before"] for e in events if e["cve"] == c
                ),
                "mean_place": {
                    r: round(float(np.mean([e["place"][r] for e in events if e["cve"] == c])), 2)
                    for r in (*RANKERS, "random")
                },
            }
            for c in cves
        }
    return result


def main() -> None:
    result = study("as committed")
    result["variants"] = {
        gaps: {k: study(gaps)[k] for k in ("share_of_list", "place", "per_cve")}
        for gaps in ("no fallback", "filled per CVE")
    }
    out = Path("eval/kev_study.json")
    out.write_text(json.dumps(result, indent=1) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=1))


if __name__ == "__main__":
    main()
