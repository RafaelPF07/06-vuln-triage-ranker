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

## ADR-004: Scoring formula (Rafael to write)
Date:    Status: proposed
Context:
Decision:
Alternatives:
Consequences:

## ADR-005: Call-graph granularity and attribute-call policy (Rafael to write)
Date:    Status: proposed
Context:
Decision:
Alternatives:
Consequences:

## ADR-006: Evaluation ground truth and leakage controls (Rafael to write)
Date:    Status: proposed
Context:
Decision:
Alternatives:
Consequences:
