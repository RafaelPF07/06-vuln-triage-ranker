"""Evaluation harness: clone pinned repos and run both rankings. PLUMBING.

Read-only with respect to the repos: we clone, check out a commit, and parse files. We never
install the scanned project or run its code (a malicious or broken setup.py could run anything).
"""

from __future__ import annotations

import json
import logging
import subprocess
from dataclasses import asdict
from pathlib import Path

from vulnrank.evaluation.corpus import CorpusRepo

log = logging.getLogger(__name__)


def checkout(repo: CorpusRepo, workdir: Path) -> Path:
    """Shallow-fetch exactly one commit into workdir/<name>. Idempotent."""
    if not repo.is_pinned:
        raise ValueError(f"{repo.name}: commit must be a full 40-char SHA, got {repo.commit!r}")
    dest = Path(workdir) / repo.name
    if not (dest / ".git").exists():
        dest.mkdir(parents=True, exist_ok=True)
        subprocess.run(["git", "init", "-q"], cwd=dest, check=True)
        subprocess.run(["git", "remote", "add", "origin", repo.url], cwd=dest, check=True)
    subprocess.run(
        ["git", "fetch", "-q", "--depth", "1", "origin", repo.commit], cwd=dest, check=True
    )
    subprocess.run(["git", "checkout", "-q", "--force", repo.commit], cwd=dest, check=True)
    return dest / repo.subdir if repo.subdir else dest


def run_repo(repo: CorpusRepo, workdir: Path, outdir: Path) -> Path:
    """Run vulnrank and the CVSS baseline on one repo; write both reports to outdir/<name>.json."""
    from vulnrank.config import load_settings
    from vulnrank.pipeline import scan

    project = checkout(repo, workdir)
    settings = load_settings()
    ours = scan(project, settings, as_of=repo.as_of or None, ranking="vulnrank")
    base = scan(project, settings, as_of=repo.as_of or None, ranking="cvss-baseline")
    outdir.mkdir(parents=True, exist_ok=True)
    out = outdir / f"{repo.name}.json"
    out.write_text(
        json.dumps(
            {"repo": asdict(repo), "vulnrank": ours.to_dict(), "baseline": base.to_dict()}, indent=2
        ),
        encoding="utf-8",
    )
    log.info("wrote %s (%d findings)", out, len(ours.findings))
    return out
