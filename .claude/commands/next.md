---
description: Propose the next 2-hour work session from PLAN.md and LOG.md
---

Read `docs/PLAN.md`, the last three entries of `docs/LOG.md`, and `git log --oneline -15`.
Run `uv run pytest -q` and note which xfail tests now XPASS (those are finished core pieces).

Then propose ONE session of about 2 hours:

1. The milestone and the 2-4 unchecked PLAN.md tasks it covers.
2. For each task: CORE (Rafael writes) or PLUMBING (Claude may write). Use the module list in CLAUDE.md.
3. For core tasks: the concept to understand first (one or two sentences), a question for Rafael to
   predict the answer to before coding, and the tests that should go from xfail to pass.
4. A "done when" check that can be run in PowerShell.

Keep it under 25 lines. Do not start writing code until Rafael picks the plan.
$ARGUMENTS
