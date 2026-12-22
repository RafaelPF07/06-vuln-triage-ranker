"""Evaluation harness: fetch pinned repos and rank their findings three ways. PLUMBING.

Read-only with respect to the repos: we fetch one commit, check out its Python and dependency
files, and parse them. We never install the scanned project or run its code (a malicious or
broken setup.py could run anything). Git hooks are not transferred by a fetch, submodules are not
fetched, and symlinks are written as plain files.
"""

from __future__ import annotations

import json
import logging
import os
import subprocess
from dataclasses import asdict, replace
from pathlib import Path

from vulnrank.evaluation.corpus import CorpusRepo

log = logging.getLogger(__name__)

# Only what the analysis reads. With a blob-less fetch, nothing else is downloaded.
SPARSE_PATTERNS = (
    "*.py",
    "pyproject.toml",
    "poetry.lock",
    "uv.lock",
    "*requirements*.txt",
    "**/requirements/**/*.txt",
    "**/requirements/**/*.in",
    "!**/tests/**",
    "!**/test/**",
    "!**/node_modules/**",
)


def git(dest: Path, *args: str) -> str:
    env = dict(os.environ, GIT_LFS_SKIP_SMUDGE="1", GIT_TERMINAL_PROMPT="0")
    proc = subprocess.run(
        ["git", *args], cwd=dest, check=True, capture_output=True, encoding="utf-8", env=env
    )
    return proc.stdout.strip()


def fetch(url: str, commit: str, dest: Path) -> None:
    """Fetch exactly one commit without file contents. Idempotent."""
    if not (dest / ".git").exists():
        dest.mkdir(parents=True, exist_ok=True)
        git(dest, "init", "-q")
        git(dest, "remote", "add", "origin", url)
        for key, value in (
            ("core.symlinks", "false"),
            ("core.longpaths", "true"),
            ("core.autocrlf", "false"),
        ):
            git(dest, "config", key, value)
    try:
        git(dest, "cat-file", "-e", f"{commit}^{{tree}}")
    except subprocess.CalledProcessError:
        git(dest, "fetch", "-q", "--depth", "1", "--filter=blob:none", "origin", commit)


def checkout(repo: CorpusRepo, workdir: Path) -> Path:
    """Put the pinned commit's Python and dependency files into workdir/<name>. Idempotent."""
    if not repo.is_pinned:
        raise ValueError(f"{repo.name}: commit must be a full 40-char SHA, got {repo.commit!r}")
    dest = Path(workdir) / repo.name
    fetch(repo.url, repo.commit, dest)
    git(dest, "sparse-checkout", "set", "--no-cone", *SPARSE_PATTERNS)
    git(dest, "checkout", "-q", "--force", repo.commit)
    head, date = git(dest, "show", "-s", "--format=%H %cs", "HEAD").split()
    expected = repo.commit_date or repo.as_of
    if (head, date) != (repo.commit, expected) or date > repo.as_of:
        raise ValueError(f"{repo.name}: corpus says {repo.commit} {expected}, git {head} {date}")
    return dest / repo.subdir if repo.subdir else dest


def run_repo(repo: CorpusRepo, workdir: Path, outdir: Path, epss_dir: Path | None = None) -> Path:
    """Scan one repo as of its commit date; write all three rankings to outdir/<name>.json."""
    from vulnrank.config import load_settings
    from vulnrank.output.json_out import report_to_json_obj
    from vulnrank.pipeline import RANKINGS, scan

    project = checkout(repo, workdir)
    settings = replace(load_settings(), epss_csv_dir=epss_dir)
    deps_file = Path(repo.deps_file) if repo.deps_file else None
    report = scan(project, settings, as_of=repo.as_of, deps_file=deps_file)
    findings = [sf.finding for sf in report.findings]
    out: dict[str, object] = {"repo": asdict(repo)}
    for name, ranking in RANKINGS.items():
        ranked = replace(report, ranking=name, findings=ranking(findings))
        out[name] = report_to_json_obj(ranked)
    outdir.mkdir(parents=True, exist_ok=True)
    path = outdir / f"{repo.name}.json"
    path.write_text(json.dumps(out, indent=1), encoding="utf-8")
    log.info("wrote %s (%d findings)", path, len(findings))
    return path
