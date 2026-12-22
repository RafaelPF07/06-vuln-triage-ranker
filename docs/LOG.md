# Work log

One entry per session, newest at the bottom. Claude Code appends a summary at session end (`/log`).

Template:

```
## YYYY-MM-DD (N h)
Milestone:
Done:
- [core, Rafael] ...
- [plumbing, Claude] ...
Tests: N passed, N xfailed, N xpassed
Learned:
Stuck on / open questions:
Next:
```

## 2026-10-21 (scaffold)
Milestone: 0
Done:
- [plumbing, Claude] Scaffold: data model, OSV/EPSS/KEV/NVD clients with disk cache, pip-audit parser, requirements/uv.lock/poetry.lock/pyproject parsers, table/Markdown/JSON/SARIF output, typer CLI, GitHub Action, CI.
- [plumbing, Claude] Recorded real API responses as fixtures; sample victim project for reachability tests.
- Core modules stubbed: reachability/imports.py, reachability/callgraph.py, reachability/analyze.py, scoring.py, evaluation/metrics.py.
Tests: 63 passed, 39 xfailed
Learned: In a live run on the sample project, plain CVSS ranks the KEV-listed libwebp bug (CVE-2023-4863, EPSS 0.9998) 6th of 35 findings.
Next: Milestone 0 on Rafael's PC, then Milestone 1.

## 2026-12-22 (Claude session, no hours logged)
Milestone: 2 to 6, and the parts of 7 that need no GitHub account
Done:
- [core, **Claude**, not Rafael; ADR-007] `imports.py`, `callgraph.py`, `analyze.py`, `scoring.py`, `metrics.py`, 16 new `symbols.toml` entries (unreviewed), metric scripts, ADR-004 to ADR-009.
- [plumbing, Claude] EPSS-only baseline, dated EPSS files, sparse harness with SHA and date check, pinning script, sensitivity, review sample, figure, README, study notes, ship checklist.
- Order of events, visible in git: ADRs, scoring weights (ae61bc3), corpus pinned (93cb2d2), lagged scenario added (42bba4e), symbols (4c5b908), reachability review (e864729), then the first metric run (5a11081). Weights unchanged throughout.
Tests: 159 passed, 0 xfailed (git on PATH; without it 6 harness tests are skipped)
Checks: dependency versions of 3 repos re-read without vulnrank's parsers, all match. SARIF of the sample project (63 results) and of one corpus repo (107 results) validates against the OASIS schema.
Result: findings to read per repo 2.8 (vulnrank), 8.0 (CVSS), 2.6 (EPSS); 5 repos, 2 CVEs; no later-KEV positive. vulnrank does not beat EPSS-only.

Sensitivity on the sample project (63 findings, live data of 2026-12-22). `uv run vulnrank scan tests\fixtures\sample_project -f json -o s.json; uv run python scripts\sensitivity.py s.json`. Kendall tau with the default order; the first item never changed:

| Weight | -50% | +50% |
|---|---|---|
| reach_reachable | 0.999 | 1.000 |
| reach_imported | 0.960 | 0.961 |
| reach_symbol_not_reached | 0.936 | 0.988 |
| reach_not_imported | 0.992 | 0.993 |
| epss_default | 0.970 | 0.998 |
| cvss_default | 0.970 | 0.998 |
| reach_unknown, reach_not_imported_indirect, all depth weights | 1.000 | 1.000 |

Open questions: is 0.01 the right default for a missing EPSS score? How could reachability be tested with labels that are about reachability?
Next: Rafael works through `docs/STUDY_NOTES.md`, reviews labels, symbols and ADRs, then `docs/SHIP_CHECKLIST.md`.

## 2026-12-22 (Claude review session, no hours logged)
Milestone: 5 to 7, review
Done:
- [core, **Claude**, not Rafael; ADR-007] Fixes in `imports.py` and `callgraph.py`, one explanation text in `scoring.py`. Weights unchanged.
- [plumbing, Claude] `files.py`, `explain.py`, safe output, dates, SARIF paths, entry points; all repositories rescanned; second study (ADR-010, rule in 085889e before any outcome); ADR-011.
Result: headline unchanged (2.8 / 8.0 / 2.6). Second study, 3 CVEs: place 2.8 (vulnrank), 24.8 (CVSS), 4.3 (EPSS).
Next: Rafael reviews ADR-010 and ADR-011, then `docs/SHIP_CHECKLIST.md`.
