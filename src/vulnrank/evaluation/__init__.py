"""Evaluation: compare vulnrank's ranking with the CVSS baseline on pinned real repositories.

corpus.py   PLUMBING  load eval/corpus.toml (repo URL, pinned commit, as-of date)
harness.py  PLUMBING  clone at the pinned commit, run the pipeline twice (vulnrank + baseline), save JSON
metrics.py  CORE      ranking metrics and the ground-truth definition (Rafael)
"""
