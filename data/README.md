# data/

Nothing in here is committed except this README and the `.gitkeep` files.

| Folder | What goes here | Written by |
|---|---|---|
| `raw/repos/`, `raw/repos-lagged/` | Evaluation repos at pinned commits (`vulnrank eval`), one folder per scenario | harness.py |
| `raw/epss/` | Dated EPSS CSVs (`epss_scores-YYYY-MM-DD.csv.gz`) for as-of evaluation | scripts/fetch_eval_data.py |
| `raw/kev/` | Snapshot of the KEV JSON used for an evaluation run, with its `catalogVersion` | scripts/fetch_eval_data.py |
| `processed/eval/`, `processed/eval-lagged/` | One JSON per repo: vulnrank, CVSS-only and EPSS-only rankings | harness.py |
| `private/` | Manual reachability labels, notes on real projects you scanned that are not public | you |

API responses are cached outside the repo (see `VULNRANK_CACHE_DIR` in `.env.example`).
Never put credentials, tokens or another organisation's private scan results in this folder.
