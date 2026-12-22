"""Evaluation corpus loader. PLUMBING."""

from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass
from pathlib import Path

_SHA = re.compile(r"^[0-9a-f]{40}$")
_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


@dataclass(frozen=True, slots=True)
class CorpusRepo:
    name: str
    url: str
    commit: str  # full 40-char SHA, never a branch name (branches move)
    as_of: str  # YYYY-MM-DD: EPSS and KEV are taken as of this date
    subdir: str = ""  # where the Python project lives inside the repo, if not the root
    deps_file: str = ""  # requirements file relative to subdir, if discovery would not find it
    notes: str = ""
    commit_date: str = ""  # committer date, checked against git; empty means "same as as_of"

    @property
    def is_pinned(self) -> bool:
        return bool(_SHA.match(self.commit))


def load_corpus(path: Path) -> list[CorpusRepo]:
    raw = tomllib.loads(Path(path).read_text(encoding="utf-8"))
    repos: list[CorpusRepo] = []
    for entry in raw.get("repo", []):
        as_of = str(entry.get("as_of", ""))
        if as_of and not _DATE.match(as_of):
            raise ValueError(f"{entry.get('name')}: as_of must be YYYY-MM-DD, got {as_of!r}")
        repos.append(
            CorpusRepo(
                name=entry["name"],
                url=entry["url"],
                commit=str(entry.get("commit", "")),
                as_of=as_of,
                subdir=entry.get("subdir", ""),
                deps_file=entry.get("deps_file", ""),
                notes=entry.get("notes", ""),
                commit_date=entry.get("commit_date", ""),
            )
        )
    names = [r.name for r in repos]
    if len(names) != len(set(names)):
        raise ValueError("duplicate repo names in corpus")
    return repos
