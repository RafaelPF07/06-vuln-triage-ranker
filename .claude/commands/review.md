---
description: Review Rafael's core code without rewriting it
---

Review the core code Rafael changed (default: `git diff main...HEAD -- src/vulnrank/reachability src/vulnrank/scoring.py src/vulnrank/evaluation/metrics.py`; or the files in: $ARGUMENTS).

Rules:
- Do NOT rewrite the code or paste a corrected version. Point at lines and explain.
- Check against the domain primer in CLAUDE.md: import resolution cases, call-graph edge cases
  (aliases, relative imports, method calls, decorators, references passed as callbacks), the
  "demote, never hide" rule, monotonicity of the score, look-ahead bias in evaluation.
- For each issue give: file:line, severity (bug / risk / style), what goes wrong, and a test
  that would expose it. Offer to write that test (tests are plumbing).
- Run `uv run pytest -q`, `uv run ruff check .`, `uv run mypy` and report results.
- End with the single most important thing to fix next.

Be blunt. If the code is fine, say so in one line.
