# Plan

Mirrors the milestones in `CLAUDE.md`. Tick tasks as they are done; `/log` does this at session end.
C = core, P = plumbing. On 2026-12-22 Rafael asked Claude to write the core too (ADR-007), so a ticked C item
means the code exists and passes, **not** that Rafael wrote it or can explain it yet. Items about Rafael's own
understanding stay open.

## Milestone 0: environment (1 h)
- [ ] P Run `.\setup.ps1`; it ends with "Setup complete"
- [x] P `uv run pytest -q` shows only passes and xfails
- [x] P `uv run vulnrank scan tests\fixtures\sample_project` prints a table (live APIs, CVSS fallback ranking)
- [ ] P Create a private GitHub repo, push `main`, check the CI workflow goes green
- [ ] Read CLAUDE.md "Domain primer" once end to end; write three questions in LOG.md

## Milestone 1: data literacy, no code (2-3 h, one session)
- [ ] Open `tests/fixtures/api/osv_vuln_GHSA-8q59-q68h-6hv4.json`; find id, aliases, severity vectors, affected ranges
- [ ] Score the v3.1 vector `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` by hand with the spec formula; check 9.8
- [ ] Look up CVE-2023-4863 in the EPSS fixture and the KEV fixture; explain why CVSS 8.8 understates it
- [ ] Run `uv run vulnrank scan tests\fixtures\sample_project --baseline -f markdown`; note where the KEV item lands
- [ ] Write in LOG.md, in your own words: what EPSS predicts, what KEV means, why CVSS alone misleads
- [ ] Done when: `/explain` quiz on EPSS, KEV, CVSS, OSV IDs answered without notes

## Milestone 2: import resolution (5-7 h) C
- [x] C `resolve_relative` (tests: `test_resolve_relative_levels`, `test_relative_*`)
- [x] C `collect_imports` for `import x`, `import x as y`, `import a.b`, `import a.b as c`
- [x] C `from x import y [as z]`, relative from-imports, star imports
- [x] C scope tracking (function-level imports), try/except duplicates
- [x] C dynamic imports: `importlib.import_module`, `__import__`, literal vs computed argument
- [x] C `ModuleImports.imported_modules`
- [x] P Extra edge-case tests Rafael asks for
- [x] Remove the module-level xfail marker from `tests/test_imports.py`
- [x] Done when: `uv run pytest tests/test_imports.py -q` all pass with no xfail marker

## Milestone 3: call graph and reachability (8-12 h) C
- [x] Write ADR for call-graph granularity and attribute-call policy in DECISIONS.md
- [x] C `build_call_graph`: function defs, scope stack, Name and Attribute-chain call resolution
- [x] C module-body nodes and importer -> module edges
- [x] C function references passed as callbacks / decorators create edges
- [x] C `find_paths` (multi-source BFS, shortest paths, cycle-safe)
- [x] C `analyze_advisory` decision rules and caveats
- [x] P Pipeline already calls the analyser; check verdicts appear in the Markdown report
- [x] Done when: `tests/test_reachability.py` passes with no xfail marker, and the sample project shows reachable / imported / not_imported

## Milestone 4: scoring model (4-6 h) C
- [x] Write the formula and a justification per term in DECISIONS.md (ADR-004) before coding
- [x] C `score_finding` with components and explanations
- [x] C `rank` with deterministic tie-breaks
- [x] P Formatters show the explanation lines (already wired; check output)
- [x] Sensitivity check: change each weight by +/-50% on the sample project; record which ranks move
- [x] Done when: `tests/test_scoring.py` passes with no xfail marker and `vulnrank scan` no longer prints the fallback warning

## Milestone 5: evaluation corpus and harness (6-10 h)
- [x] Pick 20-30 repos from `eval/corpus.toml`; for each, choose a commit 1-3 years old with a supported lock/requirements file
- [x] Record SHA and commit date (as_of) for each; drop repos that do not parse
- [x] P Download dated EPSS CSVs for each as_of date into `data/raw/epss/`; wire `--as-of` to use them
- [x] P Snapshot today's KEV feed into `data/raw/kev/` with its catalogVersion
- [x] P `vulnrank eval` produces one JSON per repo in `data/processed/eval/`
- [x] Spot-check 3 repos by hand: are the dependency versions right? (3 repos re-read without vulnrank's parsers: all versions match)
- [x] Done when: >= 20 repos produce reports for both rankings

## Milestone 6: metrics and results (5-8 h) C
- [x] C Ground-truth labels (later-KEV, later-EPSS) defined in DECISIONS.md, with leakage argument
- [x] C metrics.py functions; remove xfail marker from `tests/test_metrics.py`
- [x] C analysis script: per-repo and pooled metrics, vulnrank vs baseline, with bootstrap CIs over repos
- [x] C Manual reachability check: sample 30 "not reachable" verdicts, label by reading code, report precision (labelled by Claude; Rafael's check is still open)
- [x] P Plots (matplotlib) for README
- [x] Done when: README results table filled with real numbers and caveats

## Milestone 7: ship (3-5 h)
- [ ] P GitHub Action tested on a throwaway public repo; SARIF shows in Security tab
- [ ] P README polish, screenshot of the table and Security tab (text done, screenshots open; steps in SHIP_CHECKLIST.md)
- [ ] Tag v0.1.0
- [ ] CV bullet written with real numbers
- [ ] Rehearse the interview questions in CLAUDE.md out loud

## Rafael's review (open)
- [ ] Work through `docs/STUDY_NOTES.md` and its exercises
- [ ] Check the 30 labels in `eval/reachability_review.csv`
- [ ] Check the `symbols.toml` entries against their evidence links
- [ ] Agree with or change ADR-004, 005, 006 and 008
