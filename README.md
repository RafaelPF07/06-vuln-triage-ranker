# vulnrank

A command-line tool that puts the known vulnerabilities in a Python project's dependencies in the order to fix them, and says why each one sits where it does. It only reads the project's files; the default scan never installs or runs them.

```powershell
uv sync
uv run vulnrank scan tests\fixtures\sample_project --top 3     # no account or key needed
```

```text
# ID                  Package       KEV EPSS  CVSS Reach     Score Fix
1 GHSA-j7hp-h8jx-5ppr pillow==9.5.0 YES 1.000 8.8  imported  0.616 >= 10.0.1
2 GHSA-8q59-q68h-6hv4 pyyaml==5.3       0.062 9.3  reachable 0.058 >= 5.4
3 GHSA-6757-jp84-gxfx pyyaml==5.3       0.047 9.3  imported  0.031 >= 5.3.1
63 findings, 3 pinned dependencies checked.

#2 GHSA-8q59-q68h-6hv4
  Place 2 of 63; by CVSS alone #3, by EPSS alone #2.
  Score is 1.9 times that of #3: exploit probability x1.3, reachability x1.4.
  reachable via sampleapp.cli.main -> sampleapp.config.load_config -> sampleapp.config._parse -> yaml.load [x1]
```

Shortened; scanned on 2026-12-22, and scores change daily. Number 1 is the libwebp flaw in Pillow, which is known to be exploited. Sorting by CVSS puts it 9th.

**What the evaluation found:** on 29 real applications vulnrank beats sorting by CVSS and does not beat sorting by EPSS alone. The evidence is thin, and [Results](#results) says how thin.

## What it combines

Dependency scanners report every known CVE in every package you install. Most teams cannot fix them all, and sorting by CVSS puts severe-but-unexploitable bugs ahead of the ones attackers use. vulnrank combines four signals for each finding:

| Signal | Source | Question it answers |
|---|---|---|
| Exploit likelihood | FIRST EPSS | How likely is exploitation activity in the next 30 days? |
| Active exploitation | CISA KEV catalogue | Has this been exploited in the wild? |
| Severity | CVSS from OSV / NVD | How bad is it if exploited? |
| Reachability | Static call-graph analysis of your code (Python `ast`) | Does your code call the vulnerable function at all? |

It also accounts for dependency depth (direct vs transitive) and outputs a ranked fix list as a terminal table, Markdown, JSON, or SARIF 2.1.0 for GitHub code scanning.

## Results

**In short: vulnrank beats sorting by CVSS, and does not beat sorting by EPSS alone.** The evidence is thin: the headline rests on 5 repositories and 2 distinct CVEs, the second study on 3 CVEs.

### Main study

Setup: 29 open-source Python applications, each at its last commit before 2023-03-01, ranked with what was known on 2024-02-29 (dated EPSS and KEV). That is a team one year behind on updates. 654 findings, 111 distinct advisories. A finding counts as "mattered later" if its EPSS was below 0.1 (or missing) on that day and reached 0.1 or more on a monthly snapshot in the following year (label L2).

| Mean per repo, 5 repos with such a finding | vulnrank | CVSS only | EPSS only | Random |
|---|---|---|---|---|
| Findings to read until all are found | 2.8 (1.4 to 5.0) | 8.0 (5.2 to 10.8) | **2.6** (1.4 to 4.4) | 16.1 (12.1 to 20.1) |
| Share of the list to read | 11% (4 to 21) | 26% (18 to 35) | 10% (4 to 18) | 52% (51 to 52) |
| nDCG@10 | 0.65 (0.45 to 0.85) | 0.23 (0.06 to 0.41) | 0.65 (0.47 to 0.85) | 0.16 (0.12 to 0.21) |

| vulnrank minus baseline | Findings to read | Repos better / equal / worse |
|---|---|---|
| vs CVSS only | -5.2 (-9.2 to -0.4) | 4 / 0 / 1 |
| vs EPSS only | +0.2 (0.0 to 0.6) | 0 / 4 / 1 |

As a share of the list, the difference from CVSS is not clear: -15 points, interval -28 to +2.

All repos merged into one list of 654: to find all 5, read 152 with vulnrank, 191 with CVSS, 92 with EPSS. To find 80% of them: 24, 190 and 24.

Brackets are 95% bootstrap intervals over repositories (10,000 resamples).

![Left: findings to read per ranking. Right: place of three exploited CVEs the day before CISA listed them](docs/images/results.png)

What to keep in mind:

- **The label favours EPSS.** It is made from later EPSS scores, and EPSS predicts itself. A win over CVSS on this label is weak evidence that the order is better in reality. The better label, "added to CISA KEV later", had **0** positives among the 654 findings. The second study below uses that label in another way.
- **Two CVEs decide the result.** CVE-2024-23334 (aiohttp) is the positive in 4 of the 5 repos. Without it one repo is left, and there CVSS wins (3 findings against 7). The intervals resample repos, not CVEs, so they are too narrow.
- **When advisories published after the ranking date are included** (4,112 findings; most had no EPSS score yet), 5 repos have a later-KEV finding, again from 2 CVEs. Findings to read: vulnrank 46, CVSS 38, EPSS 50, random 70. The differences between vulnrank and both baselines have intervals that include zero: no winner.
- **Freshly updated projects show nothing.** At their last commit before 2024-03-01, 30 repos had 123 known findings and one positive, and all three rankings gave it the same place within its repo.
- **Reachability changes the order but was not shown to improve it.** Switching it off moves the headline from 2.8 to 3.0 (an exploratory check, made after seeing the result).

The weights were fixed and committed before any repository was scanned, and were not changed afterwards.

### Second study: the day before a flaw was listed as exploited (post-hoc)

Designed after the main result was known; its rule was committed before any outcome was computed ([ADR-010](docs/DECISIONS.md)). The label is a new entry in CISA KEV, which is not made from EPSS. For every such entry that hit one of the pinned repos, the repo's findings were ranked with the data of the day before. That gives 28 events but only **3 CVEs**, so there is no interval. Averages count each CVE once.

| Mean over 3 CVEs | vulnrank | CVSS only | EPSS only | Random |
|---|---|---|---|---|
| Share of the list to read (primary) | 8% | 28% | 22% | 52% |
| Place of the flaw in the list | 2.8 | 24.8 | 4.3 | 49.2 |

- **The lead over CVSS comes from two of the three CVEs, mostly one** (place 5 against 68). For libwebp the two tie at place 2.
- **The lead over EPSS is not reliable.** On the libwebp day EPSS published an incomplete file (197,252 scores instead of about 211,800), and the answer depends on how the holes are filled: vulnrank reads 6% to 15% of the list, EPSS 12% to 31%, and with no filling EPSS is ahead (12% against 15%).
- A brand-new CVE has no EPSS score yet. vulnrank then assumes 0.01, while a plain EPSS sort puts it last. That rule matters most in the first days of a flaw.
- **Reachability again shows no clear effect**: 8% of the list with it, 8% without.

### How good is "not reachable"?

386 of the 654 findings (59%) were not imported, or imported with no path to a known vulnerable function. 30 were sampled, 15 of each kind. **Labelled by Claude from the source code, awaiting Rafael's check.**

| Verdict | The statement about the project's own code is true | The vulnerable code cannot run at all |
|---|---|---|
| Not imported | 15 of 15 (80% to 100%) | **2 of 15** (4% to 38%); 6 do run through another component, 7 unclear |
| Imported, no path to the function | 15 of 15 (80% to 100%) | 15 of 15 (80% to 100%) |

The sample missed one kind of error. A later review found 4 of 235 "not imported" verdicts wrong, because the tool looked for the wrong import name (`snowflake-connector-python` is imported as `snowflake.connector`). They are corrected in all figures here, and a verdict that rests on a guessed name now says so.

So "not imported" is a fact about your code, not a safety statement. Django opens uploads with Pillow for projects that never write `import PIL`. This is why vulnrank demotes these findings and never hides them. "No path to the function" is much stronger evidence, but it needs symbol data, which 308 of the 654 findings had.

### Stability

Changing one weight by +/-50% keeps a mean Kendall tau of 0.84 or more with the default order, and at least 91% of the top 10. The first item changes in at most 3 of 29 repos.

### Reproduce

```powershell
uv run python scripts\fetch_eval_data.py
uv run vulnrank eval eval\corpus_lagged.toml --workdir data\raw\repos-lagged --outdir data\processed\eval-lagged
uv run vulnrank eval eval\corpus.toml
uv run python scripts\compute_metrics.py      # eval\results.json: every number in the tables above
uv run python scripts\sensitivity.py          # eval\sensitivity.json
uv run python scripts\kev_study.py            # eval\kev_study.json: the second study
uv run python scripts\exploratory.py          # eval\exploratory.json: leave one CVE out, ablation
uv run python scripts\sample_unreachable.py   # the 30 sampled verdicts
uv run python scripts\review_precision.py     # precision from eval\reachability_review.csv
uv run --group eval python scripts\plot_results.py
```

OSV is a live database, so a new run can return slightly different findings. The repositories are only parsed; nothing from them is installed or run. Results are aggregates on purpose: old commits of these projects say nothing about their current versions.

## How the score works

`risk = p_exploit x CVSS/10 x reachability factor x depth factor`, and findings in CISA KEV always come first. `p_exploit` is the EPSS probability. Missing data gets an explicit default (EPSS 0.01, CVSS 7.0) that the explanation shows. The reasons for each value, and the alternatives, are in [docs/DECISIONS.md](docs/DECISIONS.md).

The report also gives each finding its place by CVSS and by EPSS alone, the factors that put it above the next one, and the place it would have if the reachability verdict were wrong.

## Quick start

```powershell
uv sync
uv run vulnrank scan path\to\project
uv run vulnrank scan path\to\project --format sarif --output vulnrank.sarif
uv run vulnrank scan path\to\project --baseline   # CVSS-only ordering, for comparison
```

Supported inputs: `uv.lock`, `poetry.lock`, `requirements*.txt` (pip-compile `# via` comments give the dependency graph), `pyproject.toml` (for direct dependencies and entry points). Optional: `--pip-audit` to collect advisories with pip-audit.

> **Do not use `--pip-audit` on a project you do not trust.** pip-audit installs the project's requirements into a temporary environment, and installing a package can run its setup code. The default scan (OSV) only reads files. The evaluation did not use this flag.

## GitHub Action

See `docs/examples/vulnrank-workflow.yml`. The action writes SARIF, which `github/codeql-action/upload-sarif@v4` uploads to the Security tab.

## Limits

"Not reachable" is a **static estimate**, not proof. The analysis cannot see:

- imports and `getattr` with names computed at run time, `setattr`, monkey patching, `exec`, `eval`, pickle
- plugin systems and task names given as strings (Django app lists are partly covered)
- template code: `{{ x|xmlattr }}` calls a Python function with no Python call site
- calls a framework or another dependency makes on your behalf
- native code behind ordinary calls (libwebp under `PIL.Image.open`)
- methods called on objects of unknown type

It leans the other way where it can: using a class marks all its methods as reachable, so "reachable" is over-reported.

Other limits:

- Only `.py` files are read. Imports in notebooks, Cython files and scripts without an extension are missed.
- Most PyPI advisories do not name the affected functions. vulnrank ships a small curated list (`src/vulnrank/data/symbols.toml`); the entries were drafted by Claude from the fix commits and are not yet reviewed. Without an entry the best verdict is "imported".
- The default for a missing EPSS score (0.01) is higher than many real scores, so unscored findings can sit above scored ones.
- A few advisories exist only as PYSEC records without CVSS or an alias, and can appear twice (libwebp in Pillow does).
- Unpinned requirements cannot be checked and give a warning. If nothing could be checked, the report says so instead of "no vulnerabilities". Environment markers are ignored, and optional extras count as direct dependencies.

## Data sources

Advisories from [OSV](https://osv.dev), which aggregates the GitHub Advisory Database and the PyPA advisory database. Exploit probabilities from [EPSS by FIRST](https://www.first.org/epss/). Known exploited vulnerabilities from the [CISA KEV catalogue](https://www.cisa.gov/known-exploited-vulnerabilities-catalog). None of them endorses this project. NVD is optional (`--nvd`) and was not used for these results.

## Status and authorship

Owner: Rafael Pontes Fernandes. The code, including the core modules (import resolution, call graph, verdicts, scoring, metrics), and the evaluation were written by Claude (Anthropic) at Rafael's request; see ADR-007. `docs/STUDY_NOTES.md` explains the core.

Not done yet: testing the GitHub Action on a real repository, screenshots of the Security tab, and Rafael's review of the labels, symbols and decisions. Steps are in `docs/SHIP_CHECKLIST.md`.
