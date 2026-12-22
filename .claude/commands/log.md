---
description: Append a session summary to docs/LOG.md
---

Append an entry to `docs/LOG.md` for today's session, using the template at the top of that file.
Gather facts from `git log --since=midnight --oneline`, `git diff --stat`, and `uv run pytest -q`
(count passed / xfailed / xpassed).

Fill in: date, hours (ask Rafael if unknown), what was done (core vs plumbing, who wrote what),
tests status, what was learned (one or two concepts), open questions, next step.
Tick any finished tasks in `docs/PLAN.md`. Do not edit earlier log entries.
Extra notes from Rafael: $ARGUMENTS
