# CLAUDE.md: vulnrank (vulnerability triage ranker)

Instructions for Claude Code working in this repository with Rafael. Read this whole file at the start of every session. When this file and Rafael's message conflict, Rafael's message wins for that session; if it changes the core/plumbing split, record it in `docs/DECISIONS.md`.

## 1. Project in one paragraph

vulnrank is a command-line tool (and GitHub Action) that takes a Python project, finds the known vulnerabilities in its dependencies, and orders them by how likely they are to matter. For each finding it collects four signals: exploit likelihood (FIRST EPSS probability and percentile), evidence of active exploitation (CISA Known Exploited Vulnerabilities catalogue), technical severity (CVSS base score from OSV or NVD), and reachability (static analysis of the project's own source with Python's `ast` module: does the code import the vulnerable package and call the vulnerable function from an entry point?). It also uses dependency depth (direct vs transitive). It outputs a ranked, explained fix list as a terminal table, Markdown, JSON, or SARIF 2.1.0 for GitHub code scanning. The project is judged by an evaluation on 20-50 open-source Python applications pinned to older commits, comparing vulnrank's ordering with plain CVSS ordering against a ground truth the tool could not see.

Target CV bullet (fill the brackets with real numbers, never invent them):

> Built vulnrank, a Python CLI and GitHub Action that ranks dependency vulnerabilities using EPSS, CISA KEV, CVSS and AST call-graph reachability; on [N] open-source repos pinned to [YEAR] commits it covered all later-exploited CVEs in [X] fixes versus [Y] for CVSS ordering, and flagged [Z]% of findings as unreachable at [P]% manually checked precision.

## 2. Why this project

- Bain Technology Report 2026, cybersecurity chapter "Attacking the backlog of vulnerability alerts" (verified 2026-10-21 at https://www.bain.com/insights/cybersecuritys-new-ai-imperative-attacking-the-backlog-of-vulnerability-alerts-technology-report-2026/):
  - AI-powered scanning has raised vulnerability alerts "by as much as eightfold", beyond firms' capacity to validate and fix them.
  - Leading firms prioritise holistically, "emphasizing exploitability, reachability, systemic dependency, and blast radius". vulnrank implements the first two directly and approximates the third with dependency depth.
  - "More than half an organization's vulnerabilities are found outside critical applications."
  - AI has compressed a typical cyberattack "from an estimated 4 weeks to about 18 hours" (Figure 1), so the time to pick the right fix first matters.
- KPMG Pulse of Fintech H1 2026 notes regulators focusing harder on cyber resilience in financial services (from the project brief; not re-checked here, find the exact wording before quoting it).
- Already observed on day one: a live run on the fixture project with CVSS-only ordering put the libwebp bug CVE-2023-4863 (in CISA KEV, EPSS 0.9998) 6th out of 35 findings, behind five bugs with EPSS below 0.06. That is the problem in one line.

## 3. How to work with Rafael

### The rule: Rafael writes the core, Claude does the plumbing

Interviewers will ask Rafael to explain the heart of this project line by line. So:

**CORE modules. Claude must NOT write their implementation** unless Rafael says "write it for me" in the current session (and then only the part he names). For core work Claude: explains the concept first, asks him to predict outcomes, points at the relevant test, reviews his code, writes extra tests on request, and points out bugs with file and line. Claude may show tiny generic Python snippets that illustrate a language feature (for example how `ast.NodeVisitor.generic_visit` works on a toy tree), never code that solves the task in this repo.

| Core module | What it does |
|---|---|
| `src/vulnrank/reachability/imports.py` | Resolve imports: aliases, `from x import y`, relative imports, star and dynamic imports, per-scope bindings |
| `src/vulnrank/reachability/callgraph.py` | Build the call graph of project code plus edges into dependencies (`build_call_graph`); `CallGraph.add_edge` is a given helper |
| `src/vulnrank/reachability/analyze.py` | Reachability verdict per advisory, path finding, caveats |
| `src/vulnrank/scoring.py` | The ranking formula combining EPSS, KEV, CVSS, reachability and depth, with explanations |
| `src/vulnrank/evaluation/metrics.py` | Ranking metrics; plus the evaluation methodology and ground-truth definition (docs/DECISIONS.md ADR-006) |
| `src/vulnrank/data/symbols.toml` entries used in the evaluation | Research: which functions each advisory affects, with evidence. Claude may draft entries with a link to the fix diff; Rafael checks each one |

**Status 2026-12-22:** Rafael asked for all core modules to be written ("Write it all, plus study notes"); Claude wrote them (ADR-007). For later sessions the rule above applies again. The exercises are in `docs/STUDY_NOTES.md`.

**PLUMBING modules. Claude writes these freely**, with tests:

| Plumbing module | Status at scaffold |
|---|---|
| `models.py`, `ids.py`, `config.py`, `cache.py`, `cvss.py` | implemented, tested |
| `clients/osv.py`, `clients/epss.py`, `clients/kev.py`, `clients/nvd.py` | implemented, tested against recorded responses |
| `sources/pip_audit.py` | implemented, tested (parser); subprocess runner untested |
| `deps/` (requirements, uv.lock, poetry.lock, pyproject, graph) | implemented, tested |
| `import_names.py`, `symbols.py` (loader) | implemented, tested |
| `reachability/project.py` (file index, entry points) | implemented, tested |
| `baseline.py` (CVSS-only ranking) | implemented, tested |
| `pipeline.py` (glue) | implemented, tested |
| `output/` (table, markdown, json, sarif) | implemented, tested; SARIF validated against the OASIS schema |
| `cli.py`, `action.yml`, `.github/workflows/ci.yml` | implemented; CLI partly tested |
| `evaluation/corpus.py`, `evaluation/harness.py` | implemented, tested (harness tests need git on PATH) |
| Plots, analysis scripts that only format results | Claude writes them; Rafael writes any script that computes a metric |

If Rafael asks for something that blurs the line (for example "make the pipeline pass reachability caveats into SARIF"), that is plumbing. If a change alters what the score or a verdict means, it is core.

### Teaching style

- Explain the concept before any code. Two to five sentences, then a concrete example from this repo's fixtures.
- Before he runs a test or a command, ask him to predict the result. Then compare.
- Keep explanations tight. One idea at a time. No padding, no motivational filler.
- Be blunt about mistakes: "This is wrong because X; the test that shows it is Y." Do not soften a real bug into a "consideration".
- Challenge his assumptions. If he proposes a formula or a ground truth that leaks information or is circular, say so and say why.
- Plain English. Short sentences. He is strong in Python and maths (A* Maths and CS), new to security.
- He works on Windows 11 in PowerShell. Give PowerShell commands (backslashes in paths, `$env:VAR = "1"` for env vars, `Remove-Item -Recurse -Force` instead of `rm -rf`).
- Sessions are about 2 hours, 5-10 hours a week in term. Size suggestions to that.
- At the end of a session, run `/log` to append to `docs/LOG.md`.

### Slash commands in this repo

- `/next`: propose the next 2-hour session from PLAN.md and LOG.md.
- `/review`: review his core code against this file without rewriting it.
- `/explain <concept>`: teach one concept with a worked example and a prediction question.
- `/log`: append the session summary to LOG.md and tick PLAN.md.

## 4. Domain primer

### 4.1 Identifiers

- **CVE** (Common Vulnerabilities and Exposures): `CVE-YYYY-NNNNN`, assigned by a CVE Numbering Authority (CNA). One CVE per flaw, product-agnostic. Many PyPI advisories never get one.
- **GHSA** (GitHub Security Advisory): `GHSA-xxxx-xxxx-xxxx` (letters from a restricted alphabet). GitHub-reviewed GHSAs usually carry a CVSS vector, CWE IDs and exact affected ranges.
- **PYSEC**: `PYSEC-YYYY-N`, from the PyPA advisory database (https://github.com/pypa/advisory-database).
- **OSV**: both a schema (https://ossf.github.io/osv-schema/) and a database (osv.dev) that aggregates GHSA, PYSEC, NVD-derived and other ecosystems' advisories. Every OSV record has an `id` and `aliases`.
- **Aliases**: different IDs for the same flaw in the same package. Example from the fixtures: `GHSA-8q59-q68h-6hv4` = `PYSEC-2021-142` = `CVE-2020-14343` (PyYAML FullLoader). Treat aliases as one finding (ADR-003). Aliases are symmetric and transitive per the schema, so union-find is correct.
- **CWE**: weakness class (CWE-79 XSS, CWE-20 improper input validation). Useful for grouping, not for priority.

### 4.2 OSV record anatomy (what the clients parse)

```
id, aliases[], summary, details, published, modified
severity[]: {type: CVSS_V2 | CVSS_V3 | CVSS_V4, score: "<vector string>"}   # vectors, never numbers
affected[]: {
  package: {ecosystem: "PyPI", name, purl},
  ranges[]: {type: ECOSYSTEM | SEMVER | GIT, events: [{introduced}, {fixed} | {last_affected}]},
  versions[],                      # explicit affected versions (we do not rely on it)
  ecosystem_specific: {...},       # free-form; PyPA defines "imports": [{attribute, modules}]
  database_specific: {...}         # free-form; GHSA puts "severity": "MODERATE", cwe_ids here
}
```

Facts checked on 2026-10-21:
- `severity[].score` is a vector string; vulnrank computes the number with the `cvss` package (`cvss.py`).
- One record can cover several ecosystems. The libwebp record `GHSA-j7hp-h8jx-5ppr` lists crates.io, npm, NuGet and PyPI packages. Always filter `affected[]` by ecosystem and normalised name.
- `GIT` ranges hold commit SHAs. The first live run printed "upgrade pillow to one of 10.0.0, 1fe1bb49..." until `fixed_versions` skipped GIT ranges.
- Affected-function data: the OSV schema has no standard field. The PyPA database supports `ecosystem_specific.imports` (example `{"attribute": "ImageFont", "modules": ["PIL"]}`), but 0 of 221 OSV records sampled for pillow, jinja2, pyyaml, requests, urllib3 and django had it. Go's vulndb is the ecosystem with symbol-level data. Hence `symbols.toml` (ADR-002).

### 4.3 CVSS

CVSS v3.1 base score from eight metrics: Attack Vector (N/A/L/P), Attack Complexity (L/H), Privileges Required (N/L/H), User Interaction (N/R), Scope (U/C), and Confidentiality, Integrity, Availability impact (H/L/N).

```
ISS    = 1 - (1 - C) * (1 - I) * (1 - A)          C,I,A in {0.56 (H), 0.22 (L), 0}
Impact = 6.42 * ISS                                if Scope Unchanged
       = 7.52*(ISS-0.029) - 3.25*(ISS-0.02)^15     if Scope Changed
Exploitability = 8.22 * AV * AC * PR * UI          AV: N .85, A .62, L .55, P .2; AC: L .77, H .44
                                                   PR(U): N .85, L .62, H .27; UI: N .85, R .62
Base = 0 if Impact <= 0
     = Roundup(min(Impact + Exploitability, 10))           Scope Unchanged
     = Roundup(min(1.08 * (Impact + Exploitability), 10))  Scope Changed
```

Worked example (Milestone 1 exercise): `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` gives ISS = 1 - 0.44^3 = 0.9148, Impact = 5.873, Exploitability = 8.22 * .85 * .77 * .85 * .85 = 3.887, Base = Roundup(9.76) = 9.8.

Ratings: 0 none, 0.1-3.9 low, 4.0-6.9 medium, 7.0-8.9 high, 9.0-10.0 critical.

CVSS v4.0 adds Attack Requirements (AT), splits impact into vulnerable-system (VC/VI/VA) and subsequent-system (SC/SI/SA) metrics, and computes the score from a lookup of "macrovectors" plus interpolation rather than a closed formula. Do not reimplement it; `cvss` handles it. The PyYAML record has both: v3.1 = 9.8, v4.0 = 9.3. `Advisory.best_cvss()` prefers the highest version present; that is a choice to defend (ADR-004 should say whether v3.1 and v4.0 scores are comparable enough to mix in one ranking; they are not identical scales).

Why CVSS alone is a poor priority signal:
- It measures how bad a flaw is in the worst plausible setting, not how likely it is to be exploited. The base score ignores whether exploit code exists, whether attackers use it, and whether your deployment exposes it.
- It is coarse: a large share of advisories score 7.0 or above, so "fix all highs" is not a plan.
- It ignores your code: a 9.8 in a function you never call is less urgent than a 7.5 you call on every request.
- Scores differ between sources (NVD vs CNA vs GitHub) for the same CVE.
- The FIRST EPSS v3 paper (https://arxiv.org/abs/2302.14172) compares CVSS-threshold strategies with EPSS-threshold strategies on coverage and efficiency; read that section before designing your evaluation.

### 4.4 EPSS

- Exploit Prediction Scoring System, run by FIRST. A model that outputs, for each published CVE, the probability that exploitation activity is observed in the next 30 days.
- Updated daily. Each score has a date and a model version (the CSV header carries `#model_version:v2026.06.15,score_date:...`).
- Two numbers: `epss` (probability, 0-1) and `percentile` (share of CVEs with a lower or equal score). The distribution is extremely skewed: most CVEs sit below 0.01, so a CVE at EPSS 0.06 is around the 93rd percentile (CVE-2020-14343 in the fixtures: 0.0598, p93). Decide which one your formula uses and say why. Probability is the quantity with meaning for expected-risk arithmetic; percentile is easier to explain but flattens the top.
- Only CVEs get EPSS scores. GHSA-only or PYSEC-only advisories have none. The formula needs a rule for missing EPSS (do not treat missing as zero risk).
- EPSS predicts exploitation activity anywhere, not against your system. It knows nothing about your reachability.
- Historical scores: the API takes `date=YYYY-MM-DD`; daily CSVs exist back to 2021-04-14. Use them for as-of evaluation.

### 4.5 CISA KEV

- The US Cybersecurity and Infrastructure Security Agency's catalogue of CVEs with reliable evidence of exploitation in the wild, a clear remediation action, and a CVE ID. Federal agencies must patch listed CVEs by the `dueDate`.
- High precision, low recall: if a CVE is in KEV, it is exploited; absence means nothing. Catalogue version 2026.10.20 has 1,754 entries.
- Few library CVEs appear because KEV lists vendor products. Python-ecosystem entries do appear for applications (Langflow, MLflow, Ray in the current feed) and for native libraries bundled in wheels (libwebp CVE-2023-4863, bundled in Pillow < 10.0.1). That last one is in the fixtures.
- `dateAdded` matters for evaluation: `KevClient.lookup(cve, as_of=...)` hides entries added after the as-of date.

### 4.6 Dependencies, lockfiles and SBOMs

- **Direct dependency**: declared by the project (`[project.dependencies]`, `requirements.in`, `[tool.poetry.dependencies]`). **Transitive**: pulled in by another dependency. Depth = shortest path length from the project root in the lockfile graph (direct = 1).
- A lockfile (`uv.lock`, `poetry.lock`, pip-compile output) pins exact versions of everything, so OSV can be queried by version. A plain `requirements.txt` may be pinned (`==`) or ranges; ranges cannot be audited because the installed version is unknown. `pyproject.toml` alone has ranges only.
- pip-compile writes `# via` comments; vulnrank uses them to tell direct (`# via -r requirements.in`) from transitive (`# via flask`).
- **SBOM** (software bill of materials): a machine-readable inventory of components. Two standards: **CycloneDX** (OWASP; JSON/XML; security-oriented, has a vulnerabilities extension) and **SPDX** (Linux Foundation; ISO/IEC 5962; licence-oriented origins). pip-audit can emit CycloneDX (`-f cyclonedx-json`). An SBOM is roughly a lockfile in a standard schema; reading CycloneDX input is a stretch goal.
- Transitive vulnerabilities are reachable only through the direct dependency that uses them. vulnrank's analysis covers the project's own code, so for transitive deps "not imported" is the expected result and does not mean safe. Scoring must not treat it as safe.

### 4.7 False positives in SCA tools

Software composition analysis (SCA) tools match package versions against advisories. That over-reports because:
- The vulnerable function is never called (the reason this project exists).
- The package is a dev or test dependency that never ships.
- The vulnerable code is platform-specific (Windows-only path on a Linux server) or behind a feature flag or extra.
- The advisory's affected range is wrong or too broad (it happens; ranges are human-entered).
- Name confusion (distribution vs import name; forks).
False negatives also exist: vendored copies, unpinned dependencies, packages installed outside the lockfile, native libraries bundled in wheels under a different name.

### 4.8 Reachability

- Question: is there a path in the call graph from an entry point of the project to a vulnerable symbol of the dependency?
- Entry points: console scripts (`[project.scripts]`), `__main__.py`, `if __name__ == "__main__":` blocks. For libraries, every public function is a potential entry point (their callers are unknown). For web apps, route handlers registered by decorators.
- Verdicts used here: REACHABLE, IMPORTED, NOT_IMPORTED, UNKNOWN (see `models.Reachability`).
- Soundness vs precision: a sound analysis never misses a real path (but over-reports); a precise one reports few false paths (but may miss some). For triage, a false "unreachable" is worse than a false "reachable", so lean sound and demote, never hide.
- What Python static analysis cannot see, and must be stated in the report:
  - dynamic imports with computed names (`importlib.import_module(name)`, `__import__(var)`)
  - `getattr(obj, name)` with non-literal names, `setattr`, monkey patching
  - plugin systems (entry points, `pkg_resources`, Django `INSTALLED_APPS` strings, Celery task names)
  - `exec`, `eval`, pickle, code in templates (Jinja `{{ x|xmlattr }}` calls `do_xmlattr` with no Python call site)
  - calls made by the framework on your behalf (callbacks, signal handlers, `__del__`, descriptors, metaclasses)
  - native code reached through ordinary Python calls (libwebp under `PIL.Image.open`)
  - duck typing: `x.load()` where `x` is a parameter of unknown type
- Python import semantics that bite: `import a.b` binds `a`, not `b`; `import a.b as c` binds `c` to `a.b`; relative imports count levels from the module's package, which differs for `__init__.py`; imports inside functions are local; `try/except ImportError` creates two possible bindings.

### 4.9 SARIF

- Static Analysis Results Interchange Format, OASIS standard; GitHub code scanning accepts version 2.1.0 only.
- Shape: `{"$schema", "version": "2.1.0", "runs": [{"tool": {"driver": {"name", "rules": [...]}}, "results": [...]}]}`.
- Each rule (`reportingDescriptor`) has an `id`; each result has `ruleId`, `level` (error/warning/note), `message.text`, `locations[].physicalLocation.artifactLocation.uri` and `region.startLine`.
- GitHub specifics (verified): `rules[].properties["security-severity"]` is a string 0.1-10.0 mapping to low/medium/high/critical; `partialFingerprints.primaryLocationLineHash` is the only fingerprint GitHub uses (upload-sarif computes it if missing); limits include 25,000 results per run and 10 MB gzipped.
- vulnrank puts the location on the line that pins the package in the dependency file, because that is where the fix happens, and puts reachable call sites in `relatedLocations`.

### 4.10 Vocabulary for the scoring discussion

- Expected risk = probability x impact. EPSS supplies a probability, CVSS a proxy for impact, reachability and depth adjust the probability that the exploit applies to this project.
- Monotonicity: increasing any risk signal must never decrease the score. Tests check this.
- Lexicographic tiers vs a single number: "KEV first, then by risk" is a tiered sort; it is easy to explain and hard to game.
- Calibration: a score of 0.3 should mean something. If the formula multiplies probability-like terms, the product can still be read as a relative likelihood; additive formulas lose that reading.

## 5. Architecture

```
06-vuln-triage-ranker/
  CLAUDE.md  README.md  pyproject.toml  uv.lock  setup.ps1  action.yml  .env.example
  .claude/settings.json  .claude/commands/{next,review,explain,log}.md
  .github/workflows/ci.yml
  docs/PLAN.md  docs/DECISIONS.md  docs/LEARNING.md  docs/LOG.md  docs/examples/vulnrank-workflow.yml
  eval/corpus.toml                 candidate repos; commits filled in by hand in Milestone 5
  data/{raw,processed,private}/    git-ignored
  src/vulnrank/
    models.py        dataclasses shared by every stage
    ids.py           ID kinds, preferred display ID, alias union-find
    config.py        Settings from env / .env
    cache.py         on-disk JSON cache with TTL
    cvss.py          vector -> base score (wraps the `cvss` package)
    import_names.py  distribution name -> import names (PyYAML -> yaml)
    symbols.py       loads data/symbols.toml; merges with OSV-provided symbols
    data/symbols.toml
    clients/{osv,epss,kev,nvd}.py
    sources/pip_audit.py
    deps/{__init__,requirements,uv_lock,poetry_lock,pyproject,graph}.py
    reachability/project.py    index files, module names, entry points   (plumbing)
    reachability/imports.py    CORE
    reachability/callgraph.py  CORE
    reachability/analyze.py    CORE
    scoring.py                 CORE
    baseline.py                CVSS-only ranking
    pipeline.py                orchestration
    explain.py                 why a finding is above the next one
    files.py                   safe reading of the scanned project's files
    output/{table,markdown,json_out,sarif}.py
    evaluation/{corpus,harness}.py, evaluation/metrics.py (CORE)
    cli.py
  tests/
    conftest.py                MockTransport serving tests/fixtures/api/*
    fixtures/api/              real responses recorded 2026-10-21 (OSV, EPSS, KEV, NVD, pip-audit)
    fixtures/lockfiles/        uv.lock, poetry.lock, pip-compile and include-chain requirements
    fixtures/sample_project/   the victim project: reachable yaml.load, unreachable PIL.ImageFont, unused jinja2, a dynamic import
    fixtures/sarif-schema-2.1.0.json  OASIS schema for validation
    test_*.py                  plumbing tests pass; core tests are xfail
```

Data flow:

```
 project dir
     |
     v
 deps.discover_dependencies ---- uv.lock | poetry.lock | requirements*.txt | pyproject.toml
     |  list[Dependency] (name, version, depth, via)
     v
 OSV querybatch (or pip-audit JSON) --> ids per dependency
     |
     v
 OSV vulns/{id} --> to_advisory --> alias_groups + merge --> Advisory (CVSS via cvss.py)
     |                                                   \--> symbols.toml (+ OSV imports)
     v
 EPSS (by CVE, as_of)   KEV (by CVE, as_of)   NVD (optional CVSS fallback)
     \__________________ Finding __________________/
                          |
 reachability: project.index_project -> imports.collect_imports (CORE)
               -> callgraph.build_call_graph (CORE) -> analyze.analyze_advisory (CORE)
                          |
                          v
 scoring.rank (CORE)  or  baseline.rank_by_cvss
                          |
                          v
 Report --> table | markdown | json | sarif     (CLI / GitHub Action)

 evaluation: corpus.toml -> harness (clone pinned commit, scan twice) -> data/processed/eval/*.json
             -> metrics.py (CORE) -> results table in README
```

Rules for the data flow:
- Never import, install or execute the scanned project. Parse files only.
- Every network call goes through a client with the disk cache. Tests never touch the network.
- `as_of` flows to EPSS and KEV; nothing else may use information dated after it during evaluation.
- The pipeline must keep working while core functions raise `NotImplementedError` (it falls back to CVSS ranking and UNKNOWN reachability, with warnings). Do not remove that fallback until all core tests pass.

## 6. Data sources and external APIs

All free. None needs an account except the optional NVD key. Verified 2026-10-21 by live calls unless marked.

| Source | Endpoint | Auth | Limits | Notes |
|---|---|---|---|---|
| OSV batch | `POST https://api.osv.dev/v1/querybatch` body `{"queries":[{"package":{"name","ecosystem":"PyPI"},"version"}]}` | none | docs: "no limits on the API"; 32 MiB response cap on HTTP/1.1 | returns only `id` and `modified` per vuln, in input order; `next_page_token` when a query has >1,000 vulns or the batch >3,000; max queries per batch not documented (we send 500) |
| OSV record | `GET https://api.osv.dev/v1/vulns/{id}` | none | as above | full record; cache 24 h |
| EPSS API | `GET https://api.first.org/data/v1/epss?cve=A,B[&date=YYYY-MM-DD]` | none | rate limit not documented (unverified); default page `limit` 100 | `epss` and `percentile` are strings; response has `status`, `total`, `offset`, `limit`, `data[]` |
| EPSS bulk | `https://epss.cyentia.com/epss_scores-YYYY-MM-DD.csv.gz` (URL pattern from FIRST API page); `https://epss.empiricalsecurity.com/epss_scores-current.csv.gz` returned 200 | none | about 390k rows | first line `#model_version:...,score_date:...`, then `cve,epss,percentile`; history from 2021-04-14 |
| CISA KEV | `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` (CSV: `.../csv/known_exploited_vulnerabilities.csv`) | none | ~1-2 MB; fetch at most twice a day | fields: `cveID, vendorProject, product, vulnerabilityName, dateAdded, shortDescription, requiredAction, dueDate, knownRansomwareCampaignUse, notes, cwes` |
| NVD CVE API 2.0 | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-...` | optional key in `apiKey` header | 5 req / 30 s without key, 50 with key: commonly cited, UNVERIFIED | metrics under `cvssMetricV40/V31/V30/V2`; prefer `type: Primary`; large NVD backlog means many recent CVEs lack scores |
| pip-audit 2.10.1 | `pip-audit -r requirements.txt -f json -s osv` | none | installs into a temp venv | output `{"dependencies":[{name,version,vulns:[{id,fix_versions,aliases,description}]}],"fixes":[]}`; README shows a bare list, parser accepts both; observed duplicate entries; exit 1 when vulns found |
| GitHub upload | `github/codeql-action/upload-sarif@v4`, inputs `sarif_file`, `category` | `permissions: security-events: write` | see 4.9 | `actions: read` only for private repos |

Terms of use: OSV data is aggregated from sources with their own licences (GHSA is CC-BY 4.0; check osv.dev for others) — fine for research and a public tool that queries live, attribute sources in the README. EPSS: FIRST asks for attribution when using the data. KEV: US government public data. NVD: public, asks that products using the API display "This product uses the NVD API but is not endorsed or certified by the NVD" (from memory, unverified — check the NVD terms page before publishing). Be polite: cache, batch, set a User-Agent (config.py does), never hammer endpoints in loops without the cache.

## 7. Data model

Dataclasses in `src/vulnrank/models.py` (do not rename fields without updating formatters and tests):

| Class | Fields (type) | Notes |
|---|---|---|
| `Dependency` | name str (normalised), version str, kind DepKind, depth int, via tuple[str], source_file str or None, import_names tuple[str] | depth 1 direct, 2+ transitive, 0 unknown |
| `Severity` | kind SeverityKind, vector str or None, base_score float or None, label str or None | GHSA_LABEL kind carries "MODERATE" etc., no number |
| `VulnerableSymbol` | qualname str, source "osv" or "curated" | dotted path as the consumer writes it, e.g. `yaml.load` |
| `Advisory` | id, aliases, package, summary, details, fixed_versions, severities, cwe_ids, published, modified, symbols, references | `cve_ids` and `best_cvss()` helpers |
| `EpssScore` | cve, epss float, percentile float, date str, model_version str or None | |
| `KevEntry` | cve, vendor_project, product, name, date_added, due_date, known_ransomware, cwes | |
| `ReachabilityResult` | status Reachability, paths list[list[str]], sites list[(path, line)], caveats list[str] | |
| `Finding` | dependency, advisory, epss, kev, reachability | `cvss_score` property |
| `ScoredFinding` | finding, score float, rank int, explanation list[str], components dict[str, float] | components feed the JSON output and the evaluation |
| `Report` | project, generated_at, tool_version, findings, dependencies_scanned, warnings, ranking | `ranking` is "vulnrank", "cvss-baseline" or "cvss-baseline (fallback)" |

Core-side types: `ImportBinding(local_name, target, module, scope, lineno)`, `ModuleImports(module, bindings, star_imports, dynamic)`, `CallGraph(nodes, edges, sites, unresolved)`, `ProjectIndex(root, modules, entry_points, test_modules)`, `Weights` (scoring parameters).

JSON report (`output/json_out.py`, `schema_version` 1): one object per finding with rank, score, id, aliases, package, version, dependency_kind, depth, via, fixed_versions, cvss, cvss_vector, epss, epss_percentile, epss_date, kev, kev_date_added, reachability, reachability_paths, reachability_caveats, symbols, components, explanation. The evaluation reads this format; bump `schema_version` if a field changes meaning.

`symbols.toml`: table per advisory ID with `package`, `symbols` (list of dotted names), `evidence` (URL to the fix commit or advisory text), `confidence` (high, medium, low, unreviewed).

`eval/corpus.toml`: `[[repo]]` tables with `name`, `url`, `commit` (40-char SHA), `as_of` (YYYY-MM-DD), optional `subdir`, `notes`.

## 8. Milestones

Hours are focused work. Each has a "done when" check. Detailed tasks are in `docs/PLAN.md`.

**M0. Environment (1 h).** Run `.\setup.ps1`, push to a private GitHub repo, read the domain primer once.
Done when: setup ends with "Setup complete", `uv run vulnrank scan tests\fixtures\sample_project` prints a table, CI is green on GitHub.

**M1. Data literacy, no code (2-3 h, one session).** Read the PyYAML, Pillow and libwebp fixture records; hand-score one CVSS vector; look up EPSS and KEV for CVE-2023-4863; compare `--baseline` output with what you would fix first and why.
Done when: LOG.md has, in his words, what EPSS predicts, what KEV means and why CVSS alone misleads, and the hand calculation gives 9.8.

**M2. Import resolution (5-7 h, core).** `resolve_relative`, `collect_imports`, `imported_modules`.
Done when: `tests\test_imports.py` passes with its xfail marker removed; he can explain the `import a.b` binding rule and the `__init__.py` level rule.

**M3. Call graph and reachability (8-12 h, core).** ADR-005 first. Then `build_call_graph`, `find_paths`, `analyze_advisory`.
Done when: `tests\test_reachability.py` passes with markers removed; the sample project report shows pyyaml reachable with the path `sampleapp.cli.main -> sampleapp.config.load_config -> sampleapp.config._parse -> yaml.load`, pillow imported, jinja2 not imported, and a caveat for the dynamic import in `plugins.py`.

**M4. Scoring model (4-6 h, core).** ADR-004 first: formula, justification per term, missing-data rules. Then `score_finding` and `rank`.
Done when: `tests\test_scoring.py` passes with markers removed, the CLI stops printing the fallback warning, and a sensitivity table (each weight +/-50%) is in LOG.md.

**M5. Evaluation corpus and harness (6-10 h).** Fill 20-30 repos in `eval\corpus.toml` with real SHAs and dates; dated EPSS CSVs and a KEV snapshot in `data\raw\`; run `vulnrank eval`.
Done when: at least 20 repos produce JSON reports for both rankings, three spot-checked by hand.

**M6. Metrics and results (5-8 h, core).** ADR-006 (ground truth and leakage). Implement metrics, compute pooled and per-repo results with bootstrap confidence intervals over repos, manually label 30 "not reachable" verdicts.
Done when: the README results table holds real numbers with intervals and the stated limits.

**M7. Ship (3-5 h).** Test the Action on a throwaway public repo, check the Security tab, screenshots, tag v0.1.0, write the CV bullet.
Done when: a public repo shows vulnrank alerts in its Security tab and the README is complete.

### Evaluation methodology (core; Rafael designs, this is the frame)

The question: if a team fixes findings in the order a tool gives, how quickly do they fix the ones that turn out to matter?

1. **Corpus.** 20-50 open-source Python applications (applications pin versions; libraries usually do not). For each, a commit 1-3 years old with a supported lockfile. Record SHA and commit date as `as_of`. Candidates are in `eval/corpus.toml`.
2. **Inputs at as_of only.** EPSS from the dated CSV for `as_of`; KEV filtered to `dateAdded <= as_of`. Advisories: use today's OSV data (the question is "which of the bugs that existed in this code mattered"); note this choice and its effect in ADR-006. Advisories published after `as_of` describe bugs that were present but unknown at the time; decide whether to include them and run both ways if unsure.
3. **Ground truth that the tool did not see.** Options: (a) later-KEV: CVE added to KEV after `as_of`; (b) later-EPSS: EPSS rose above a threshold (for example 0.1) in the 12 months after `as_of`; (c) manual reachability labels for a sample. (a) is the strongest but sparse; (b) is denser but partly predicted by EPSS itself at `as_of`, which favours vulnrank, so state that bias. Never use a label that is also an input at the same date.
4. **Comparisons.** vulnrank vs CVSS-only baseline vs EPSS-only (a stronger baseline; if vulnrank does not beat EPSS-only, say so) vs random order (expected value).
5. **Metrics.** Effort-to-cover (fixes needed to cover 100% / 80% of relevant findings), precision@k and recall@k for k = 5, 10, nDCG@10, plus Kendall tau between vulnrank and baseline to show how different the orders are.
6. **Uncertainty.** Repos are the unit. Bootstrap over repos for confidence intervals. Report per-repo results too; one large repo must not dominate a pooled number.
7. **Reachability accuracy, separately.** Sample about 30 findings marked NOT_IMPORTED or IMPORTED-not-reachable, read the code, label. Report precision of "not reachable" with its interval. This is the number an interviewer will push on.
8. **Do not tune on the test set.** Fix `Weights` using a few dev repos or first principles before running the full corpus; report any later change as a second, separately labelled result.

## 9. Testing strategy and quality bar

- `uv run pytest` must be green (passes plus xfails) at every commit. Plumbing tests run offline against `tests/fixtures/api/` via `httpx.MockTransport` (see `conftest.py`).
- Core tests exist and are marked `xfail(strict=False)`. When a core test file passes fully, delete its xfail marker in the same commit, so future regressions fail loudly. XPASS in the output means "you finished something; remove the marker".
- Write the failing test first for any new core behaviour. Claude may write extra tests for core code on request (tests are plumbing), but must not write the code that makes them pass.
- Coverage target: 90% line coverage on `reachability/` and `scoring.py` once implemented (`uv run pytest --cov=vulnrank --cov-report=term-missing`). Plumbing: cover the parsing paths; do not chase coverage on network error branches.
- Property tests for scoring: monotonicity in each input, KEV tier, determinism, no mutation of inputs (already in `test_scoring.py`).
- Reachability tests use only the fixture project and inline source strings. Add a fixture file for every bug found in the evaluation (regression corpus).
- `ruff check .` and `ruff format --check .` clean. `mypy` strict on `src/` clean (configured in pyproject).
- Live API tests, if added, carry `@pytest.mark.network` and skip unless `$env:VULNRANK_LIVE_TESTS = "1"`.
- To refresh fixtures: record new responses into `tests/fixtures/api/`, keep them small (trim `references` and `versions`), and note the date in the test docstring.

## 10. Commands (PowerShell)

```powershell
# setup (idempotent)
.\setup.ps1
# or manually
uv sync
Copy-Item .env.example .env

# run
uv run vulnrank scan tests\fixtures\sample_project
uv run vulnrank scan C:\path\to\project --format markdown --top 20
uv run vulnrank scan C:\path\to\project --format sarif --output vulnrank.sarif
uv run vulnrank scan C:\path\to\project --baseline            # CVSS-only ordering
uv run vulnrank scan C:\path\to\project --as-of 2023-06-01    # EPSS/KEV as of a date
uv run vulnrank scan C:\path\to\project --pip-audit-json audit.json
uv run vulnrank deps C:\path\to\project
uv run vulnrank cache-clear
uv run vulnrank eval eval\corpus.toml

# offline (cache only)
$env:VULNRANK_OFFLINE = "1"; uv run vulnrank scan tests\fixtures\sample_project; Remove-Item Env:VULNRANK_OFFLINE

# test and lint
uv run pytest -q
uv run pytest tests\test_imports.py -q
uv run pytest -q --cov=vulnrank --cov-report=term-missing
uv run ruff check .
uv run ruff format .
uv run mypy

# optional pip-audit collector
uv sync --extra audit
```

## 11. Conventions

- Python 3.11+, type hints everywhere, `from __future__ import annotations`. Dataclasses over dicts once data crosses a module boundary.
- Style: ruff (line length 100), ruff format. Plain names (`advisory`, not `adv_obj`).
- Logging: `logging.getLogger(__name__)`; no `print` outside `cli.py` and `output/`. `-v` turns on debug.
- Config: environment variables, loaded from `.env` by `config.load_settings()`. No secrets in code or fixtures.
- Errors: clients raise `httpx.HTTPStatusError` or `OfflineError`; the pipeline turns recoverable problems into `Report.warnings`; never swallow exceptions silently.
- Commits: Conventional Commits. `feat(reachability): resolve relative imports`, `fix(osv): skip GIT ranges`, `test(scoring): monotonic in EPSS`, `docs: ADR-004 scoring formula`, `chore: ...`. Mention "core" work in the body so the history shows who wrote what.
- Branches: `main` always green; work on `m2-imports`, `m3-callgraph`, `m4-scoring`, `m5-eval`, `fix/<thing>`. Merge with a short PR description even when working alone.
- Notebooks: `notebooks/` (create when needed), named `NN-topic.ipynb`, outputs cleared before commit. Anything a notebook computes that ends up in the README must also exist as a script under `scripts/`.
- Data: per `data/README.md`. Raw data is never edited in place.
- Docs: decisions go in `docs/DECISIONS.md` as ADRs; session notes in `docs/LOG.md`.

## 12. Pitfalls and traps

1. **Alias double counting.** One flaw, three IDs (GHSA, PYSEC, CVE). pip-audit also repeats IDs (seen in the recorded fixture). Merge before ranking or the same bug takes two top slots.
2. **Multi-ecosystem records.** Take fix versions only from the `affected[]` entry whose ecosystem is PyPI and whose normalised name matches; the libwebp record lists npm and crates.io packages too.
3. **GIT ranges.** `fixed` in a GIT range is a commit SHA. Skip GIT ranges when telling users which version to install.
4. **Distribution name vs import name.** PyYAML imports as `yaml`, Pillow as `PIL`, scikit-learn as `sklearn`. A missing mapping turns a reachable finding into "not imported". Extend `import_names.KNOWN` whenever the evaluation finds a miss.
5. **Name normalisation.** `PyYAML`, `pyyaml`, `Py_YAML` are the same distribution (PEP 503). Compare normalised names everywhere.
6. **"Not imported" is not "safe".** Static analysis misses dynamic imports, plugins, templates and native code; transitive deps are never imported by the project directly. Demote; never drop or zero a finding.
7. **Missing data treated as zero.** No EPSS (GHSA-only advisory) or no CVSS (PYSEC-only record) must not sort a finding to the bottom by accident. Decide explicit defaults and show them in the explanation.
8. **Look-ahead bias in evaluation.** Using today's EPSS or today's KEV to rank a 2022 commit makes the tool look clairvoyant. Use dated EPSS CSVs and `as_of` KEV filtering. Also beware circularity: later-EPSS as ground truth correlates with EPSS at `as_of`.
9. **Mixing CVSS versions.** v3.1 and v4.0 scores of the same flaw differ (PyYAML: 9.8 vs 9.3). Pick a rule and keep it consistent between vulnrank and the baseline, or the comparison is unfair.
10. **`import a.b` binds `a`.** And `from . import x` inside `__init__.py` resolves one level differently from a normal module. Both are classic resolver bugs; tests cover them.
11. **Running scanned code.** Never `pip install` or import a scanned repo; `setup.py` can run anything. pip-audit installs requirements into a temp venv, which also runs build backends; use it only on trusted inputs or rely on the OSV path.
12. **Unpinned requirements.** `requests>=2.0` cannot be audited; report it as a warning, never guess "latest".
13. **Platform and extras.** Lockfiles include packages for other platforms and optional extras. uv.lock root optional-dependencies are treated as direct; say so in the README. Markers are not evaluated yet.
14. **Cache staleness in demos.** EPSS and KEV change daily; a cached KEV from last month can miss a fresh entry. TTLs are 12 h for EPSS/KEV; `vulnrank cache-clear` before demos.
15. **SARIF identity.** GitHub tracks alerts by ruleId plus location fingerprint. Changing the display ID rule (ADR-003) or file paths re-opens every alert.
16. **Windows paths.** SARIF URIs must use forward slashes and be relative to the repo root; use `Path.as_posix()` when adding new locations.

## 13. Definition of done (CV version), README, CV and interview

Definition of done:
- All core tests pass with xfail markers removed; CI green on Ubuntu and Windows for 3.11-3.13.
- `vulnrank scan` works on any repo with uv.lock, poetry.lock or pinned requirements, in all four formats.
- Evaluation run on at least 20 pinned repos; results table with intervals; reachability precision from manual labels.
- ADR-004 (formula), ADR-005 (call graph), ADR-006 (evaluation) written.
- GitHub Action demonstrated on a public repo with alerts in the Security tab.
- `symbols.toml` entries used in the evaluation all reviewed with evidence.

README must contain: one-paragraph pitch, the signal table, results table with real numbers and the ground-truth definition, a screenshot of the table output and of the GitHub Security tab, quick start, limits section (copy 4.8 blind spots), data source attribution (OSV, FIRST EPSS, CISA KEV, NVD notice if used), and a link to DECISIONS.md.

CV: the bullet in section 1 with real numbers. Optionally a second bullet: "Wrote an AST-based import resolver and call-graph builder for Python handling aliases, relative and dynamic imports; validated on [N] advisories with hand-curated vulnerable-symbol data."

Interview questions he should be able to answer:

1. **Why not just sort by CVSS?** Strong answer: CVSS measures worst-case severity, not likelihood or relevance; most advisories cluster at high scores; it ignores exploitation evidence and your code. Cite the sample-project result (KEV bug ranked 6th by CVSS) and the evaluation numbers.
2. **What exactly does EPSS predict, and what does it not know?** Probability of observed exploitation activity in the next 30 days, per CVE, updated daily; knows nothing about your deployment, reachability, or non-CVE advisories; probability vs percentile and the skewed distribution.
3. **Walk me through your scoring formula.** Each term, why multiply or add, KEV tier, missing-data defaults, monotonicity, how he chose weights without tuning on the test set, what the sensitivity analysis showed.
4. **How does your reachability analysis work?** Index files, resolve imports per scope (aliases, from-imports, relative levels), build function-level call graph, multi-source BFS from entry points to vulnerable symbols, return paths and caveats.
5. **What can't static analysis see in Python?** Dynamic imports, getattr with computed names, plugins, templates, framework callbacks, monkey patching, native code, duck-typed calls on parameters. How each shows up in the report as a caveat, and why the tool demotes rather than hides.
6. **Where do you get the list of vulnerable functions?** OSV has no standard field; PyPA's `ecosystem_specific.imports` is mostly empty (0 of 221 sampled); curated `symbols.toml` with evidence; without symbols the verdict is "imported". Stretch: extracting changed functions from fix commits, and why that is noisy.
7. **How did you evaluate it, and how did you avoid look-ahead bias?** Pinned commits, as-of EPSS and KEV, ground truth from later events, baselines including EPSS-only, bootstrap over repos, manual reachability labels.
8. **What is the false-negative risk of your reachability verdicts, and how did you measure it?** Manual sample, precision of "not reachable" with interval, examples of misses and why.
9. **Direct vs transitive: how do you compute depth, and how should transitive findings be ranked?** BFS on the lockfile graph; transitive bugs reachable only via the direct dep's code; why NOT_IMPORTED is expected for them and must not mean safe.
10. **Why OSV instead of pip-audit or NVD?** Exact-version batch queries, aggregates GHSA and PYSEC with vectors, no venv installs; pip-audit failed on old pins; NVD lacks package-version mapping for PyPI and has a backlog.
11. **How do aliases work, and what breaks if you ignore them?** Union-find over aliases, preferred display ID, double counting otherwise.
12. **What is SARIF and how does GitHub use it?** Rules, results, locations, security-severity mapping, fingerprints and alert identity, upload-sarif with security-events permission.
13. **What would you build next?** Fix-commit diffing for symbols, inter-procedural analysis into direct deps for transitive reachability, CycloneDX input, VEX output.
14. **Is this a security risk itself?** It never executes scanned code; pip-audit path does install packages so it is optional; caches only public data.

## 14. Stretch goals

- Extract vulnerable symbols automatically from fix commits (OSV `references` of type FIX or GIT ranges): diff, map changed lines to enclosing functions, filter tests and docs; measure agreement with curated entries.
- Transitive reachability: analyse the direct dependency's installed source to see whether it calls the vulnerable symbol of the transitive one (project -> flask -> werkzeug).
- Framework-aware entry points: Flask/FastAPI route decorators, Django URLconf, Celery tasks, click/typer commands.
- CycloneDX SBOM input and OpenVEX output (statements like "not_affected: vulnerable_code_not_in_execute_path").
- PR comment mode: Markdown summary diffed against the base branch ("this PR adds 2 findings, one reachable").
- Learning-to-rank on the evaluation labels with a strict train/test split by repo, compared with the hand-written formula.
- Dependency confusion / typosquat check on unknown package names (read-only lookups).
- Speed: process pool for parsing, and a benchmark on a large repo (Sentry, Airflow).

## 15. Safety, legal and ethics

- Defensive tool only. It reads public advisory data and the source code of projects Rafael has permission to scan. No exploit code, no proof-of-concept payloads, no scanning or probing of anyone's systems. The fixture project calls `yaml.load` with a normal config file; keep fixtures like that.
- Never execute, import or install code from scanned repositories. The evaluation harness only clones and parses.
- Respect API terms: cache responses, batch requests, identify the client with a User-Agent, attribute FIRST EPSS, OSV sources and CISA in the README; include the NVD notice if NVD data is used (check its current wording).
- Scanning other people's public repos is fine for research; do not publish a "these projects are vulnerable" list naming maintainers. Report aggregate results. If the evaluation finds a reachable, unfixed vulnerability in a current version of a project, report it privately to the maintainers through their security policy, not in the README.
- Results are advisory. The README must say that a "not reachable" verdict is a static estimate, not proof of safety.
- No secrets in the repo. `.env` is git-ignored and Claude Code is denied read access to it and to `data/private/`.
