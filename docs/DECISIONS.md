# Architecture decision log

One entry per decision that someone could reasonably have made differently. Newest at the bottom.
Template:

```
## ADR-NNN: title
Date: YYYY-MM-DD    Status: proposed | accepted | superseded by ADR-MMM
Context: what forced a decision
Decision: what we chose
Alternatives: what else was considered and why not
Consequences: what this makes easier / harder; how we would notice it was wrong
```

## ADR-001: OSV as the primary advisory source, pip-audit optional
Date: 2026-10-21    Status: accepted
Context: We need advisories for exact package versions. pip-audit is the standard tool but resolves requirements by installing them into a temporary virtualenv, which needs network, is slow, and failed in testing on `pillow==9.5.0` under Python 3.13 (no wheel). It also only reads requirements files.
Decision: Query OSV `/v1/querybatch` directly with the versions parsed from lockfiles, then fetch full records from `/v1/vulns/{id}`. pip-audit stays available via `--pip-audit` or `--pip-audit-json`.
Alternatives: pip-audit only (simpler, but slow and fails on old pins, which is exactly what the evaluation needs); PyPI JSON API vulnerability field (PyPA advisories only, no GHSA CVSS vectors).
Consequences: We own version parsing, so a parsing bug becomes a missed vulnerability. The lockfile parser tests guard this. pip-audit output still useful as a cross-check in the evaluation.

## ADR-002: Curated symbol list because OSV PyPI records lack affected functions
Date: 2026-10-21    Status: accepted
Context: Reachability needs to know which functions are vulnerable. The OSV schema has no standard field; the PyPA advisory database supports `affected[].ecosystem_specific.imports`, but 0 of 221 OSV records sampled for pillow, jinja2, pyyaml, requests, urllib3 and django carried it (checked 2026-10-21).
Decision: Ship `src/vulnrank/data/symbols.toml`, keyed by advisory ID, with evidence links. Merge OSV-provided symbols when present. Without symbols, the best verdict is IMPORTED.
Alternatives: Diff the fix commit automatically to extract changed functions (good stretch goal, noisy: fixes often touch helpers, tests and docs); treat "imported" as "reachable" (sound but then reachability adds nothing for most findings).
Consequences: Coverage of the evaluation is limited by how many advisories get curated. The report must state how many findings had symbol data. Curation effort is real research and goes in the README.

## ADR-003: Display ID preference GHSA > PYSEC > CVE, alias groups merged
Date: 2026-10-21    Status: accepted
Context: One flaw appears as PYSEC-2021-142, GHSA-8q59-q68h-6hv4 and CVE-2020-14343. pip-audit even emits duplicate entries. Counting these separately inflates totals and double-ranks findings.
Decision: Union-find over aliases per package; one Finding per group; display the GHSA ID when present because GitHub-reviewed records carry CVSS vectors and CWE IDs; EPSS/KEV looked up on every CVE alias.
Alternatives: CVE as display ID (familiar, but many PyPI advisories have no CVE).
Consequences: The SARIF ruleId is the GHSA ID; changing this later changes alert identity in GitHub.

## ADR-004: Scoring formula
Date: 2026-12-22    Status: accepted (drafted by Claude; Rafael to review and defend or change)
Context: One finding has four signals (EPSS, KEV, CVSS, reachability) plus depth. They must become one order that a person can argue with. The weights below were fixed from first principles before any corpus repository was cloned or scanned; the commit that adds `scoring.py` predates the corpus SHAs.
Decision:

    tier  = 0 if the CVE is in KEV, else 1                      (KEV always first)
    risk  = p_exploit * impact * reach_factor * depth_factor
    order = (tier, -risk, advisory id, package)

| Term | Value | Why |
|---|---|---|
| `p_exploit` | EPSS **probability**; 1.0 if in KEV | Expected risk is probability x impact, and only the probability can be multiplied that way. The percentile flattens the top: 0.06 and 0.9 are both "above p93". KEV is an observation, not a forecast, so its probability is 1 |
| missing EPSS | 0.01 | No CVE, or not scored yet. It is not zero. 0.01 is above the bulk of EPSS scores (CLAUDE.md 4.4: most CVEs are below 0.01), so an unscored finding lands in the upper part of the unremarkable group and never at the bottom |
| `impact` | CVSS base / 10 | Severity as a fraction. CVSS already contains an exploitability part, so there is some double counting; v4.0 has no separate impact sub-score, so using the base score is the only rule that works for all versions |
| missing CVSS | GHSA label midpoint if present (low 2.0, moderate 5.5, high 8.0, critical 9.5), else 7.0 | 7.0 is the medium/high boundary. Unknown severity should not read as harmless |
| `reach_factor` reachable | 1.0 | A static path exists |
| imported, no symbol data | 0.7 | The code uses the package; we do not know whether it uses the vulnerable part |
| unknown | 0.6 | No evidence; slightly below "we know it is used" |
| imported, symbols known, no path | 0.3 | Real evidence of lower relevance, from an analysis with blind spots |
| not imported, direct dependency | 0.2 | Declared but not referenced. Not zero: servers, database drivers and plugins look like this |
| not imported, transitive or unknown depth | 0.5 | The expected result for a transitive package, so it says almost nothing. Close to "unknown" on purpose |
| `depth_factor` | direct 1.0, unknown 0.9, transitive 0.8 | A transitive package is used through somebody else's code, so fewer of its features are exposed. Small, because Flask -> Werkzeug is fully exposed |

Missing data and every factor appear in `ScoredFinding.explanation`.
Alternatives: (a) additive weights: a bug with probability near zero would still collect points for severity, and the score loses its meaning as relative expected risk; (b) EPSS percentile: easier to explain, wrong scale; (c) learned weights: needs labels we do not have, and would overfit 20-30 repos; (d) KEV as a multiplier instead of a tier: then a low EPSS/unreachable KEV entry could sink, and confirmed exploitation is the strongest evidence available.
Consequences: EPSS spans about four orders of magnitude while the other factors together span about one, so **the order will be close to EPSS order**, with CVSS and reachability deciding between findings of similar EPSS. That is a predicted property, not a surprise: the evaluation must therefore compare with EPSS-only, not just CVSS. A *not imported* transitive finding (0.5 x 0.8 = 0.40) scores above a *not imported* direct one (0.2); this is deliberate, because the same verdict is evidence in one case and not in the other. CVSS v3 and v4 scores are mixed (highest version wins) in vulnrank and in the CVSS baseline alike, so neither side gains, but the scales are not identical.
How we would notice it was wrong: vulnrank loses to EPSS-only by more than noise, or +/-50% weight changes reorder the top of the list.

## ADR-005: Call-graph granularity, attribute calls and entry points
Date: 2026-12-22    Status: accepted (drafted by Claude; Rafael to review)
Context: Decide how much of Python to model. For triage a false "not reachable" costs more than a false "reachable".
Decision:
1. **Function-level nodes**, plus one node per module body and one per class.
2. **References count as calls.** Any resolved `Name` or attribute chain that is read creates an edge, so callbacks, URL tables and `map(f, xs)` work without special cases. A decorated function gets an edge from the scope that defines it, except for a short list of decorators that register nothing (`property`, `staticmethod`, `functools.*`, ...).
3. **Class -> all its methods.** Touching a class makes every method reachable. This over-approximates, and it covers `obj.method()` where the type of `obj` is unknown, overrides, and framework callbacks.
4. **Attribute calls on unknown objects** (`x.load()` where `x` is a parameter): no edge; the call is recorded in `CallGraph.unresolved`. If the method name equals the last part of a vulnerable symbol, the verdict carries a caveat. Rejected: an edge to every `*.load`, which makes nearly everything reachable. Simple local assignments (`y = YAML(); y.load(f)`) are followed.
5. **Imports run code**: importing a project module adds an edge to its body and to its parent packages' bodies.
6. **Entry points**: console scripts, `__main__`, main guards. If the project imports a web or task framework (Django, Flask, FastAPI, Celery, ...), every non-test module body is an entry point too, and classes with an external base class count as registered, because frameworks load modules by name from settings. Dotted strings that exactly name project code count as references.
7. **Symbol match**: target T hits symbol S if T == S, T is below S (`S.method`), or S is below T when T itself was passed around (a class or module object was used as a value).
8. **Strings naming the package** (`INSTALLED_APPS = ["rest_framework"]`, `"django.middleware..."`) count as imported.
9. **Unresolved dynamic imports do not block NOT_IMPORTED**; they add a caveat. Most real applications contain one, so returning UNKNOWN each time would remove all information. The scoring keeps the finding visible either way.
10. **No entry point, no framework**: a library. If symbols are known and the package is imported, the verdict is UNKNOWN.
Alternatives: module-level graph (sound but equals "imported"); PyCG-style assignment graph (more precise, far more code); mypy or pyright types (needs dependencies installed, which rule 15 of CLAUDE.md forbids).
Consequences: over-reports reachability, on purpose. Known misses: duck-typed calls into dependencies, templates, transitive use inside dependencies, `setattr`/monkey patching, modules the project loads from outside the repository.

## ADR-006: Evaluation ground truth and leakage controls
Date: 2026-12-22    Status: accepted (drafted by Claude before any corpus repository was scanned; Rafael to review)
Context: "Did it matter later?" must be defined before looking at results, from data the ranking could not see.
Decision:
- **Commits.** One rule for every repo: the last commit on the default branch before 2024-03-01, as reported by git. `as_of` is its commit date, and it must fall in 2023-09-01..2024-02-29. Reason: EPSS model v3 ran from 2023-03-07 to 2025-03-16, so both `as_of` and the 12-month follow-up sit inside one model version. Crossing a version change would label findings "risen" because the model changed. Repos with no supported, parseable, pinned file at that commit are dropped, with the reason recorded.
- **Primary population: advisories published on or before `as_of`.** Those are the ones a team could have seen. A second run includes later advisories ("present but unknown") and is labelled as such.
- **Unit**: (repo, package, alias-merged advisory). Repos are the unit of resampling.
- **Labels** (all exclude information dated on or before `as_of`):
  - L1 *later-KEV*: a CVE of the finding was added to KEV after `as_of`, up to the snapshot date.
  - L2 *EPSS riser*: EPSS at `as_of` is missing or below 0.1, and EPSS is at least 0.1 on at least one follow-up snapshot (first day of each month, up to 365 days after `as_of`).
  - L3 *EPSS high later*: EPSS at least 0.1 on a follow-up snapshot, whatever it was at `as_of`. Mostly circular; reported only to show how large the circularity is.
- **Headline choice, fixed now**: L1 if at least 5 repos have an L1 positive; otherwise L2, with the L1 count reported next to it.
- **Rankings compared**: vulnrank, CVSS-only, EPSS-only (missing EPSS last, ties by CVSS), random (closed-form expectation).
- **Metrics**: effort to cover 100% and 80% (as a count and as a share of findings), precision and recall at 5 and 10, nDCG@10, Kendall tau. Per-repo metrics average over repos with at least one positive. Pooled metrics merge all repos into one list. 95% intervals: percentile bootstrap over repos, 10,000 resamples, fixed seed, and paired differences.
Leakage argument: EPSS and KEV inputs are dated `as_of` or earlier; the source tree is the commit; weights were committed first. **Remaining look-ahead**: advisory records are today's, so CVSS vectors, affected ranges and curated symbols may have been added or corrected after `as_of`. This helps the CVSS baseline as much as vulnrank. **Remaining circularity**: L2 and L3 are EPSS outputs, and EPSS at `as_of` predicts later EPSS, which favours EPSS-only and vulnrank over CVSS. A win over CVSS on L2 is weaker evidence than a win on L1.
Alternatives: choosing each commit by hand (invites cherry-picking); public-exploit databases as labels (would mean collecting exploit code, out of scope).
Consequences: L1 is expected to be sparse, because KEV rarely lists libraries.

### ADR-006 amendment: a second scenario, "lagged deployment"
Date: 2026-12-22    Status: accepted. Written after the 30 repos were scanned and **before any label was computed or any metric run**. What was known when deciding: only the counts below.
Context: At their own commit date these projects are well maintained: only 124 findings in 30 repos had an advisory published by `as_of`, and several repos had none. That is too few to compare rankings.
Decision: keep the original scenario ("current", as pre-specified) and add "lagged": the last commit before 2023-03-01, ranked with everything known on 2024-02-29. This is a team that has not updated for a year, which is when a triage order is needed. Same candidate list, same selection rule, `as_of` = 2024-02-29 for every repo, commit dates in 2022-09-01..2023-02-28. `as_of` is no longer the commit date, but it is still later than the code and earlier than every label, so there is no look-ahead. **Headline scenario: lagged**, population "known at as_of", label chosen by the L1/L2 rule above. The current scenario is reported next to it.
Consequences: the headline describes stale deployments, not freshly updated ones.

## ADR-007: Core modules written by Claude in this session
Date: 2026-12-22    Status: accepted
Context: CLAUDE.md section 3 reserves the core modules for Rafael unless they say otherwise in the current session.
Decision: Rafael chose "Write it all, plus study notes" for this session. Claude therefore wrote `reachability/imports.py`, `callgraph.py`, `analyze.py`, `scoring.py`, `evaluation/metrics.py`, the metric scripts, the ADR-004/005/006 text and the new `symbols.toml` drafts.
Consequences: The project must not be presented as hand-written by Rafael. `docs/STUDY_NOTES.md` contains the explanations and re-implementation exercises; the milestone items that are about Rafael's own understanding stay unticked in PLAN.md.

### ADR-006 notes added during the evaluation
Date: 2026-12-22
- **Missing EPSS day.** EPSS published no scores for 2024-12-01 (neither the archive nor the API has them); the follow-up snapshot of that month is 2024-12-02.
- **Counts moved.** The amendment above says 124 known findings in the current scenario. The final run, a few hours later and with more curated symbols, has 122. OSV is a live database; the exact cause was not traced. The published figures come from the final run.
- **Symbol curation rule.** Advisories of packages imported in at least 5 lagged repos, most frequent first (`scripts/list_curation_candidates.py`), with an identifiable Python function. 16 entries were added and one extended, all before any label was computed. Advisories where a framework calls the code (Werkzeug and Django request parsing) or the flaw is native were left without symbols, because "no path found" would be misleading there.
- **Reachability review.** 30 verdicts, 15 per kind, seed 7. Drawn and labelled before the ranking metrics were run. No code changed as a result.

## ADR-008: What the evaluation showed, and what was not changed
Date: 2026-12-22    Status: accepted (Claude; Rafael to review)
Context: L1 has 0 positives in the headline population, so by the rule fixed in ADR-006 the headline label is L2. It has 5 positives in 5 repos, from 2 CVEs.
Findings (`eval/results.json`): vulnrank needs 2.8 findings per repo, CVSS-only 8.0, EPSS-only 2.6. Pooled: 152, 191, 92. **vulnrank does not beat EPSS-only**, and on the pooled list it is worse. ADR-004 predicted an order close to EPSS; the data do not show that the extra signals help with this label. The label also says nothing about reachability: EPSS does not know a project's code, so a correct "not reachable" demotion of a positive counts as a mistake.
Weakness found: with later advisories included, one repo's positive has a real EPSS score of 0.002 and lands below dozens of unscored findings, which get the default 0.01. The default is too high when most findings are unscored.
Decision: keep the weights. Changing the default now would be tuning on the test set. A change needs new data and a separately labelled second result.
Alternatives: dropping L2 after seeing it (cherry-picking); headlining L3, where vulnrank and EPSS-only both look excellent (circular).
Consequences: the honest claim is "better than CVSS on an EPSS-based label, no better than EPSS". What vulnrank adds over EPSS is the explanation, the KEV tier, a rule for unscored findings and the evidence about the code. A test of reachability needs labels about reachability, such as more manual reviews.

## ADR-009: Bugs found by the evaluation, and one replaced test
Date: 2026-12-22    Status: accepted
- The call graph was slow on large projects and grew without limit on `self.x = self.x.y` and on modules importing each other. Lookups are now cached and cycles cut; regression tests are in `tests/test_callgraph.py`.
- Many distribution names were missing from `import_names.KNOWN` and would have given false "not imported" verdicts.
- `tests/test_pipeline_output.py` had a test that the pipeline falls back to CVSS while the core is a stub. The fallback is gone, so `test_scan_ranks_and_explains` replaced it. No other scaffold test was removed or loosened.

## ADR-010: A second, post-hoc study with KEV additions as the only label
Date: 2026-12-22    Status: accepted (Claude; Rafael to review). The rule was committed before any outcome of this study was computed.
Context: The headline (ADR-008) rests on a label made from later EPSS scores, which favours EPSS, and on two CVEs. KEV is the better label, but no finding known on 2024-02-29 was added later. That fixed ranking date is the problem: most flaws are published and exploited within weeks, so few are known and not yet exploited on any one day.
Known when this rule was written: everything in `eval/results.json`, including that 14 findings (from 2 CVEs per scenario) have a KEV addition after `as_of`, and that 16 lagged and 2 current findings were already in KEV at `as_of`. Not known: which places any ranking gives them on the day used here.
Decision:
- **Snapshots**: every repository of both pinned corpora, unchanged. Nothing is added or left out.
- **Events**: every KEV entry added after the snapshot's commit date, up to the stored catalogue of 2026-12-18, whose CVE is a finding of that snapshot.
- **Ranking day**: the day before the KEV entry. The list holds the findings whose advisory was published by then, with the EPSS scores and KEV entries of that day. If EPSS published nothing that day, the day before it. An event whose advisory was published later cannot be ranked; it is counted and left out.
- **Outcome**: place of the finding divided by the length of the list (primary), and the place itself.
- **Averages**: within a CVE first, then over CVEs, so that one CVE in many repositories counts once. Bootstrap over CVEs if there are at least 5, otherwise no interval.
- **Compared**: vulnrank, CVSS only, EPSS only, random order, and vulnrank with every reachability factor set to 1. Weights unchanged.
Limits known in advance: few CVEs; a snapshot can be years old on the day of the event; exploitation is often public before the KEV entry, so EPSS may already have reacted; advisory records are today's.

### ADR-010 result
Date: 2026-12-22. `eval/kev_study.json`: 28 events, 3 CVEs (libwebp CVE-2023-4863 in 16 snapshots, CVE-2026-48710 in 6, CVE-2026-111497 in 6). No event was left out. Fewer than 5 CVEs, so no interval.

| Mean over CVEs | vulnrank | CVSS | EPSS | vulnrank without reachability | Random |
|---|---|---|---|---|---|
| Share of the list, primary | 0.081 | 0.283 | 0.218 | 0.080 | 0.523 |
| Place | 2.8 | 24.8 | 4.3 | 3.7 | 49.2 |

**A gap in the data, found after the run.** EPSS has 197,252 scores for 2023-09-12, against 211,787 the day before and 212,049 the day after; the CVE-2023 entries looked up are among the missing. The rule only foresaw a day with no scores. The committed script used the previous day for a repo that got no score at all, and nothing for a repo that got some. The table above is that run, unchanged. Two variants were added afterwards. Share of the list, vulnrank / EPSS: 0.150 / 0.124 with no fallback, 0.059 / 0.313 with every missing score taken from the previous day. CVSS stays at 0.283.
Reading: ahead of CVSS on average in all three versions, but on libwebp only when the holes are filled. No conclusion against EPSS. Reachability changes the share by less than 0.002 in the committed run, makes it worse with no fallback (0.150 against 0.108) and better with full filling (0.059 against 0.071), so no effect is shown.

## ADR-011: What the December 2026 review changed
Date: 2026-12-22    Status: accepted (Claude; Rafael to review)
Reproduced by failing tests first (`tests/test_untrusted_input.py`, end of `tests/test_callgraph.py`).
- **False "no path" or "not imported".** Not followed before: `import_module("yaml").load`, names bound with `global`, sibling imports in a folder without `__init__.py`, scripts in `setup.py` and `setup.cfg`, plugin entry points, unusual main guards, packages called `build` or `env`. The import name of about 25 distributions was guessed wrongly.
- **Untrusted input.** An include line in a requirements file could read files outside the project and quote their lines in the report. Deeply nested code, UTF-16 files and broken TOML crashed the scan. Advisory and lockfile text could put links, HTML and terminal codes into reports.
- **Misleading output.** "No known vulnerabilities found" when nothing had been checked. Fix advice that listed versions at or below the installed one (59 of the 639 findings with a fix in the main study). SARIF paths and lines that pointed at the wrong file or at another package's entry. `--as-of 2023-9-01` let later KEV entries through. Development files were recognised by substring, so `requirements-latest.txt` was skipped without a word. Only the first of two pins of a package was checked.
- **Effect on the evaluation**, all repositories rescanned with unchanged weights:

| | Before | After |
|---|---|---|
| Findings to read: vulnrank / CVSS / EPSS | 2.8 / 8.0 / 2.6 | 2.8 / 8.0 / 2.6 |
| Merged list | 152 / 191 / 92 | 152 / 191 / 92 |
| Findings, main study | 653 | 654 (a second pin in one repo) |
| Not imported | 235 | 231 (4 corrected) |
| Reachable | 75 | 75 |
| Findings with later advisories included | 4,104 | 4,112 |
| Known findings, current scenario | 122 | 123 |

The call-graph fixes changed no verdict in the corpus; every changed verdict came from the import names. The 30 reviewed verdicts are unchanged. `scripts/sample_unreachable.py` now draws a slightly different sample (29 of 30 the same), so the row numbers in `eval/reachability_review.csv` refer to the sample drawn before this review.
