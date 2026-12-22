# Learning

Every URL below was opened on 2026-10-21 unless marked otherwise. Read the "first" items before the milestone that needs them; the rest are for depth and interviews.

## Reading list

### Vulnerability data and identifiers (Milestone 1)
- First: OSV schema, the format every advisory in this project arrives in. Read `id`, `aliases`, `affected[].ranges`, `severity`, `ecosystem_specific`. https://ossf.github.io/osv-schema/
- First: OSV API docs (query, querybatch, vulns/{id}). https://google.github.io/osv.dev/api/ and https://google.github.io/osv.dev/post-v1-querybatch/
- OSV web UI, useful to look up any ID by hand. https://osv.dev/
- PyPA advisory database README (PYSEC IDs, the `ecosystem_specific.imports` field). https://github.com/pypa/advisory-database
- NVD CVE API 2.0 docs. https://nvd.nist.gov/developers/vulnerabilities
- PEP 503 and the name-normalisation spec (why `PyYAML` == `pyyaml` == `py_yaml`). https://peps.python.org/pep-0503/ and https://packaging.python.org/en/latest/specifications/name-normalization/

### Severity and exploit prediction (Milestones 1 and 4)
- First: CVSS v3.1 specification, sections 2 (base metrics) and 7 (formulas). https://www.first.org/cvss/v3.1/specification-document
- CVSS v4.0 specification (new "AT" metric, supplemental metrics, no simple closed-form formula). https://www.first.org/cvss/v4.0/specification-document
- First: EPSS FAQ (what the probability means, 30-day window, daily updates). https://www.first.org/epss/faq
- EPSS API documentation. https://www.first.org/epss/api
- "Probability, percentiles, and binning" (why percentile and probability tell different stories). https://www.first.org/epss/articles/prob_percentile_bins
- Jacobs et al., "Exploit Prediction Scoring System (EPSS)" (the original paper). https://arxiv.org/abs/1908.04856
- Jacobs et al., "Enhancing Vulnerability Prioritization: Data-Driven Exploit Predictions with Community-Driven Insights" (EPSS v3, includes the comparison with CVSS-threshold strategies; read the efficiency/coverage section before designing the evaluation). https://arxiv.org/abs/2302.14172
- CISA KEV catalogue and JSON feed. https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json (feed verified; the HTML page https://www.cisa.gov/known-exploited-vulnerabilities-catalog blocks automated fetches, open it in a browser)

### Reachability and call graphs (Milestones 2 and 3)
- First: Python `ast` module docs: `Import`, `ImportFrom`, `Call`, `Attribute`, `NodeVisitor`. https://docs.python.org/3/library/ast.html
- Green Tree Snakes, the field guide to Python ASTs (old but the clearest walkthrough). https://greentreesnakes.readthedocs.io/en/latest/
- Salis et al., "PyCG: Practical Call Graph Generation in Python" (ICSE 2021). Read sections 1-3 for the problem and the hard cases. https://arxiv.org/abs/2103.00587
- Ponta, Plate, Sabetta, "Beyond Metadata: Code-centric and Usage-based Analysis of Known Vulnerabilities in Open-source Software" (the Eclipse Steady paper; the original argument for reachability in SCA). https://arxiv.org/abs/1806.05893
- Go vulnerability management and the govulncheck design (the ecosystem that ships symbol-level data and does reachability by default; the model this project copies). https://go.dev/blog/vuln and https://go.dev/doc/security/vuln/

### Dependencies, lockfiles, SBOMs (plumbing background)
- uv project sync and lockfile concepts. https://docs.astral.sh/uv/concepts/projects/sync/ and https://docs.astral.sh/uv/concepts/projects/layout/
- Poetry basic usage (poetry.lock). https://python-poetry.org/docs/basic-usage/
- pip-tools (pip-compile and its `# via` annotations). https://pip-tools.readthedocs.io/en/latest/
- Dependency specifiers (markers, extras). https://packaging.python.org/en/latest/specifications/dependency-specifiers/
- pip-audit README (output formats, exit codes). https://github.com/pypa/pip-audit (fetched via WebFetch; blocks plain curl)
- CycloneDX specification overview. https://cyclonedx.org/specification/overview/
- SPDX. https://spdx.dev/

### Output and integration (Milestone 7)
- SARIF 2.1.0 OASIS standard (sections 3.14 run, 3.27 result, 3.49 reportingDescriptor). https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html
- GitHub: SARIF support for code scanning (supported properties, `security-severity`, limits). https://docs.github.com/en/code-security/code-scanning/integrating-with-code-scanning/sarif-support-for-code-scanning
- GitHub: uploading a SARIF file (`upload-sarif@v4`, permissions). https://docs.github.com/en/code-security/code-scanning/integrating-with-code-scanning/uploading-a-sarif-file-to-github

### Motivation
- Bain Technology Report 2026, "Cybersecurity's New AI Imperative: Attacking the Backlog of Vulnerability Alerts". https://www.bain.com/insights/cybersecuritys-new-ai-imperative-attacking-the-backlog-of-vulnerability-alerts-technology-report-2026/
- KPMG Pulse of Fintech H1 2026 (regulators' focus on cyber resilience). Not opened: find it on kpmg.com before quoting it.

## Concepts to be able to explain

Tick when you can explain it out loud in under a minute without notes, with an example from this repo.

- [ ] CVE vs GHSA vs PYSEC vs OSV ID, and what an alias is
- [ ] What OSV `affected[].ranges` events mean (introduced / fixed / last_affected) and why ECOSYSTEM vs GIT ranges differ
- [ ] CVSS v3.1 base metrics (AV, AC, PR, UI, S, C, I, A) and how 9.8 arises for the PyYAML bug
- [ ] What CVSS v4.0 changed and why many advisories still only carry v3.1
- [ ] Why CVSS is a severity measure, not a priority measure
- [ ] EPSS: what event it predicts, over what window, what the percentile means, and why the distribution is so skewed
- [ ] CISA KEV: entry criteria, why it is high precision and low recall, and why few library CVEs are in it
- [ ] Look-ahead bias when evaluating against EPSS/KEV, and how `as_of` prevents it
- [ ] Direct vs transitive dependencies; how depth is computed from a lockfile graph
- [ ] SBOM: what CycloneDX and SPDX are and how an SBOM relates to a lockfile
- [ ] Why SCA tools produce false positives (version-only matching, unused code paths, platform-specific deps, test-only deps)
- [ ] Python import semantics: `import a.b` binds `a`; aliases; relative imports and the `__init__.py` off-by-one
- [ ] Call graph: nodes, edges, soundness vs precision, why Python makes it hard (dynamic dispatch, monkey patching, getattr)
- [ ] Reachability verdicts and what each one does and does not guarantee
- [ ] The scoring formula, term by term, and what happens at the edges (missing EPSS, missing CVSS, KEV with low CVSS)
- [ ] Ranking metrics: precision@k, recall@k, nDCG, effort-to-cover, Kendall tau
- [ ] SARIF: run, tool.driver.rules, result, locations, partialFingerprints, security-severity
- [ ] Why a scanner should never run the code it scans
