"""Evaluation: compare vulnrank's ranking with the CVSS baseline on pinned real repositories.

corpus.py   PLUMBING  load eval/corpus.toml (repo URL, pinned commit, as-of date)
harness.py  PLUMBING  clone at the pinned commit, rank with vulnrank, CVSS and EPSS, save JSON
metrics.py  CORE      ranking metrics (written by Claude, ADR-007)
"""
