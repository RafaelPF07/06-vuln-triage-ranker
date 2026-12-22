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
