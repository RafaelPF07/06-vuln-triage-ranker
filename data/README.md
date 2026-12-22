# data/

Nothing in here is committed except this README and the `.gitkeep` files.

| Folder | What goes here | Written by |
|---|---|---|
| `raw/repos/` | Evaluation repos cloned at pinned commits (`vulnrank eval`) | harness.py |
| `raw/epss/` | Dated EPSS CSVs (`epss_scores-YYYY-MM-DD.csv.gz`) for as-of evaluation | you, by hand |
| `raw/kev/` | Snapshot of the KEV JSON used for an evaluation run, with its `catalogVersion` | you, by hand |
| `processed/eval/` | One JSON per repo: vulnrank report + baseline report | harness.py |
| `processed/results/` | Metric tables and plots for the README | your analysis notebook/script |
| `private/` | Manual reachability labels, notes on real projects you scanned that are not public | you |

API responses are cached outside the repo (see `VULNRANK_CACHE_DIR` in `.env.example`).
Never put credentials, tokens or another organisation's private scan results in this folder.
