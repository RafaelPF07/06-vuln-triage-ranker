# Plan

Mirrors the milestones in `CLAUDE.md`. Tick tasks as they are done; `/log` does this at session end.
C = core (Rafael writes), P = plumbing (Claude may write).

## Milestone 0: environment (1 h)
- [ ] P Run `.\setup.ps1`; it ends with "Setup complete"
- [ ] P `uv run pytest -q` shows only passes and xfails
- [ ] P `uv run vulnrank scan tests\fixtures\sample_project` prints a table (live APIs, CVSS fallback ranking)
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
- [ ] C `resolve_relative` (tests: `test_resolve_relative_levels`, `test_relative_*`)
- [ ] C `collect_imports` for `import x`, `import x as y`, `import a.b`, `import a.b as c`
- [ ] C `from x import y [as z]`, relative from-imports, star imports
- [ ] C scope tracking (function-level imports), try/except duplicates
- [ ] C dynamic imports: `importlib.import_module`, `__import__`, literal vs computed argument
- [ ] C `ModuleImports.imported_modules`
- [ ] P Extra edge-case tests Rafael asks for
- [ ] Remove the module-level xfail marker from `tests/test_imports.py`
- [ ] Done when: `uv run pytest tests/test_imports.py -q` all pass with no xfail marker

## Milestone 3: call graph and reachability (8-12 h) C
- [ ] Write ADR for call-graph granularity and attribute-call policy in DECISIONS.md
- [ ] C `build_call_graph`: function defs, scope stack, Name and Attribute-chain call resolution
- [ ] C module-body nodes and importer -> module edges
- [ ] C function references passed as callbacks / decorators create edges
- [ ] C `find_paths` (multi-source BFS, shortest paths, cycle-safe)
- [ ] C `analyze_advisory` decision rules and caveats
- [ ] P Pipeline already calls the analyser; check verdicts appear in the Markdown report
- [ ] Done when: `tests/test_reachability.py` passes with no xfail marker, and the sample project shows reachable / imported / not_imported

## Milestone 4: scoring model (4-6 h) C
- [ ] Write the formula and a justification per term in DECISIONS.md (ADR-004) before coding
- [ ] C `score_finding` with components and explanations
- [ ] C `rank` with deterministic tie-breaks
- [ ] P Formatters show the explanation lines (already wired; check output)
- [ ] Sensitivity check: change each weight by +/-50% on the sample project; record which ranks move
- [ ] Done when: `tests/test_scoring.py` passes with no xfail marker and `vulnrank scan` no longer prints the fallback warning

## Milestone 5: evaluation corpus and harness (6-10 h)
- [ ] Pick 20-30 repos from `eval/corpus.toml`; for each, choose a commit 1-3 years old with a supported lock/requirements file
- [ ] Record SHA and commit date (as_of) for each; drop repos that do not parse
- [ ] P Download dated EPSS CSVs for each as_of date into `data/raw/epss/`; wire `--as-of` to use them
- [ ] P Snapshot today's KEV feed into `data/raw/kev/` with its catalogVersion
- [ ] P `vulnrank eval` produces one JSON per repo in `data/processed/eval/`
- [ ] Spot-check 3 repos by hand: are the dependency versions right?
- [ ] Done when: >= 20 repos produce reports for both rankings

## Milestone 6: metrics and results (5-8 h) C
- [ ] C Ground-truth labels (later-KEV, later-EPSS) defined in DECISIONS.md, with leakage argument
- [ ] C metrics.py functions; remove xfail marker from `tests/test_metrics.py`
- [ ] C analysis script: per-repo and pooled metrics, vulnrank vs baseline, with bootstrap CIs over repos
- [ ] C Manual reachability check: sample 30 "not reachable" verdicts, label by reading code, report precision
- [ ] P Plots (matplotlib) for README
- [ ] Done when: README results table filled with real numbers and caveats

## Milestone 7: ship (3-5 h)
- [ ] P GitHub Action tested on a throwaway public repo; SARIF shows in Security tab
- [ ] P README polish, screenshot of the table and Security tab
- [ ] Tag v0.1.0
- [ ] CV bullet written with real numbers
- [ ] Rehearse the interview questions in CLAUDE.md out loud
