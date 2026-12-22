# Ship checklist (Milestone 7)

Nothing here has been done yet. Claude did not push, tag or create any repository or account.
Replace `<you>` with the GitHub user name.

## Before publishing

- [ ] Read `docs/STUDY_NOTES.md` and do at least the first four exercises. The core code was written by Claude (ADR-007); do not present it as hand-written.
- [ ] Review ADR-004, ADR-005, ADR-006, ADR-010 and ADR-011. Change what you disagree with; a changed weight means a second, separately labelled result.
- [ ] Check the entries in `src/vulnrank/data/symbols.toml` against their evidence links, then change `confidence`.
- [ ] Check the 30 reachability labels in `eval/reachability_review.csv` (labelled by Claude) and correct the README figure if you disagree.
- [ ] Decide whether `CLAUDE.md`, `docs/LEARNING.md` and `docs/LOG.md` should be public. They contain planning notes and career goals.
- [ ] Add a `LICENSE` file (pyproject.toml says MIT; the file does not exist).

## 1. Create the repository

1. On github.com create an empty repository named `vulnrank`, private at first. No README, licence or .gitignore.
2. In PowerShell, inside the project folder:

```powershell
git switch main
git merge --ff-only review-improvements
git remote add origin https://github.com/<you>/vulnrank.git
git push -u origin main
```

3. Open the Actions tab. The `ci` workflow must be green on Ubuntu and Windows for Python 3.11, 3.12 and 3.13. Only Windows with Python 3.15 has been tested so far.

## 2. Fill in the placeholders

- [ ] `INFORMATION_URI` in `src/vulnrank/output/sarif.py`
- [ ] `user_agent` in `src/vulnrank/config.py`
- [ ] `YOUR-GITHUB-USER` in `docs/examples/vulnrank-workflow.yml`

## 3. Test the Action

1. Make `vulnrank` public. A public repository gets code scanning for free, and other repositories can only use an action they can read.
2. Create a second, throwaway **public** repository, for example `vulnrank-demo`.
3. Copy the contents of `tests/fixtures/sample_project` into it. The files are only parsed; nobody installs them.
4. Copy `docs/examples/vulnrank-workflow.yml` to `.github/workflows/vulnrank.yml`. Use `@main` instead of `@v0` until a tag exists. Push.
5. Check:
   - [ ] the workflow is green and the job summary shows the Markdown report;
   - [ ] Security > Code scanning lists the alerts;
   - [ ] the libwebp alert (CVE-2023-4863) is an error, and the PyYAML alert shows `config.py` as a related location;
   - [ ] clicking an alert opens the pinned line in `requirements.txt`;
   - [ ] a second run on the same commit adds no duplicate alerts.
6. Set `fail-on-kev: "true"`, push, and check that the step fails. The upload step needs `if: always()` to run after that failure.
7. Take the two screenshots for the README: the terminal table and the Security tab.

## 4. Release

- [ ] `git tag v0.1.0`, `git push origin v0.1.0`, then create the moving tag `v0` that the example workflow uses.
- [ ] Archive or delete `vulnrank-demo`, or keep it as the live demo.
- [ ] CV bullet: use only figures from `eval/results.json`, and say who wrote what if asked.