from pathlib import Path

import pytest

from vulnrank.evaluation.corpus import load_corpus

ROOT = Path(__file__).resolve().parents[1]


def test_shipped_corpus_loads() -> None:
    repos = load_corpus(ROOT / "eval" / "corpus.toml")
    assert len(repos) >= 20
    assert len({r.name for r in repos}) == len(repos)


def test_pinning_and_validation(tmp_path: Path) -> None:
    p = tmp_path / "c.toml"
    p.write_text(
        '[[repo]]\nname = "a"\nurl = "https://example.invalid/a.git"\n'
        f'commit = "{"a" * 40}"\nas_of = "2023-01-01"\n'
        '[[repo]]\nname = "b"\nurl = "https://example.invalid/b.git"\ncommit = "main"\n',
        encoding="utf-8",
    )
    a, b = load_corpus(p)
    assert a.is_pinned and not b.is_pinned
    p.write_text('[[repo]]\nname = "a"\nurl = "u"\nas_of = "01/01/2023"\n', encoding="utf-8")
    with pytest.raises(ValueError):
        load_corpus(p)
