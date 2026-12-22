# vulnrank

Rank the vulnerabilities in a Python project's dependencies by how likely they are to hurt you, and explain the order.

Dependency scanners report every known CVE in every package you install. Most teams cannot fix them all, and sorting by CVSS puts severe-but-unexploitable bugs ahead of the ones attackers use. vulnrank combines four signals for each finding:

| Signal | Source | Question it answers |
|---|---|---|
| Exploit likelihood | FIRST EPSS | How likely is exploitation activity in the next 30 days? |
| Active exploitation | CISA KEV catalogue | Has this been exploited in the wild? |
| Severity | CVSS from OSV / NVD | How bad is it if exploited? |
| Reachability | Static call-graph analysis of your code (Python `ast`) | Does your code call the vulnerable function at all? |

It also accounts for dependency depth (direct vs transitive) and outputs a ranked fix list as a terminal table, Markdown, JSON, or SARIF 2.1.0 for GitHub code scanning.

## Results

Evaluated on [N] open-source Python applications pinned to commits from [YEAR RANGE], against plain CVSS ordering:

| Metric | CVSS baseline | vulnrank |
|---|---|---|
| Fixes needed to cover all later-KEV findings | [X] | [Y] |
| nDCG@10 (ground truth: [LABEL]) | [X] | [Y] |
| Findings marked not reachable (manually checked sample: [precision]) | n/a | [Z]% |

See `docs/DECISIONS.md` for the scoring formula and `CLAUDE.md` for the evaluation method.

## Quick start

```powershell
uv sync
uv run vulnrank scan path\to\project
uv run vulnrank scan path\to\project --format sarif --output vulnrank.sarif
uv run vulnrank scan path\to\project --baseline   # CVSS-only ordering, for comparison
```

Supported inputs: `uv.lock`, `poetry.lock`, `requirements*.txt` (pip-compile `# via` comments give the dependency graph), `pyproject.toml` (for direct dependencies and entry points). Optional: `--pip-audit` to collect advisories with pip-audit.

## GitHub Action

See `docs/examples/vulnrank-workflow.yml`. The action writes SARIF, which `github/codeql-action/upload-sarif@v4` uploads to the Security tab.

## Limits

Static reachability cannot see dynamic imports, `getattr` with computed names, plugin systems, template code, or native-code paths. vulnrank demotes findings it believes unreachable; it never hides them. Most PyPI advisories do not list affected functions, so vulnrank ships a small curated symbol list; without symbol data the best verdict is "imported".

## Status

[Work in progress. Built by Rafael Pontes Fernandes.]
