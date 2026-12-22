"""Harness and dated-EPSS plumbing, against a local git repository (no network)."""

import gzip
import json
import shutil
import subprocess
from pathlib import Path

import pytest

from tests.conftest import SAMPLE_PROJECT
from vulnrank.baseline import rank_by_epss
from vulnrank.cache import DiskCache
from vulnrank.clients.epss import EpssClient, csv_path
from vulnrank.deps import discover_dependencies
from vulnrank.evaluation.corpus import CorpusRepo
from vulnrank.evaluation.harness import checkout, run_repo
from vulnrank.models import Advisory, Dependency, EpssScore, Finding
from vulnrank.pipeline import Clients

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")


def git(cwd: Path, *args: str) -> str:
    identity = ("-c", "user.name=t", "-c", "user.email=t@example.invalid")
    return subprocess.run(
        ["git", *identity, *args], cwd=cwd, check=True, capture_output=True, text=True
    ).stdout.strip()


@pytest.fixture
def pinned(tmp_path: Path) -> CorpusRepo:
    origin = tmp_path / "origin"
    shutil.copytree(SAMPLE_PROJECT, origin)
    (origin / "logo.png").write_bytes(b"x")
    (origin / "tests").mkdir()
    (origin / "tests" / "test_x.py").write_text("", encoding="utf-8")
    git(origin, "init", "-q")
    git(origin, "config", "uploadpack.allowFilter", "true")
    git(origin, "config", "uploadpack.allowAnySHA1InWant", "true")
    git(origin, "add", "-A")
    git(origin, "commit", "-q", "-m", "x", "--date", "2024-01-05T00:00:00")
    sha, date = git(origin, "show", "-s", "--format=%H %cs").split()
    return CorpusRepo("sample", origin.as_uri(), sha, date)


def test_checkout_takes_only_analysed_files(pinned: CorpusRepo, tmp_path: Path) -> None:
    dest = checkout(pinned, tmp_path / "work")
    assert (dest / "sampleapp" / "cli.py").exists() and (dest / "requirements.txt").exists()
    assert not (dest / "logo.png").exists() and not (dest / "tests").exists()
    assert checkout(pinned, tmp_path / "work") == dest  # idempotent


def test_checkout_rejects_wrong_date_and_unpinned(pinned: CorpusRepo, tmp_path: Path) -> None:
    wrong = CorpusRepo(pinned.name, pinned.url, pinned.commit, "2001-01-01")
    with pytest.raises(ValueError, match="corpus says"):
        checkout(wrong, tmp_path / "work")
    with pytest.raises(ValueError, match="40-char"):
        checkout(CorpusRepo("x", pinned.url, "main", ""), tmp_path / "work")


def test_run_repo_writes_three_rankings(
    pinned: CorpusRepo, tmp_path: Path, clients: Clients, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("vulnrank.pipeline.default_clients", lambda settings: clients)
    path = run_repo(pinned, tmp_path / "work", tmp_path / "out")
    data = json.loads(path.read_text(encoding="utf-8"))
    ids = [{f["id"] for f in data[k]["findings"]} for k in ("vulnrank", "cvss-baseline")]
    assert ids[0] == ids[1] and len(ids[0]) == 4
    assert data["epss-baseline"]["ranking"] == "epss-baseline"


def test_dated_csv_is_used_instead_of_the_api(tmp_path: Path) -> None:
    text = (
        "#model_version:v2023.03.01,score_date:2024-02-01T00:00:00+0000\n"
        "cve,epss,percentile\nCVE-2020-14343,0.5,0.9\nCVE-1999-0001,0.1,0.2\n"
    )
    csv_path(tmp_path, "2024-02-01").write_bytes(gzip.compress(text.encode()))
    client = EpssClient(None, DiskCache(tmp_path / "c"), csv_dir=tmp_path)  # type: ignore[arg-type]
    got = client.get_scores(["CVE-2020-14343", "CVE-2099-1111"], date="2024-02-01")
    assert got == {
        "CVE-2020-14343": EpssScore("CVE-2020-14343", 0.5, 0.9, "2024-02-01", "v2023.03.01")
    }


def test_explicit_requirements_file(tmp_path: Path) -> None:
    (tmp_path / "requirements").mkdir()
    (tmp_path / "requirements" / "base.txt").write_text("pyyaml==5.3\n", encoding="utf-8")
    found = discover_dependencies(tmp_path, deps_file=Path("requirements/base.txt"))
    assert found.source == "requirements/base.txt"
    assert found.dependencies[0].source_file == "requirements/base.txt"


def test_epss_baseline_puts_missing_last() -> None:
    def finding(vid: str, epss: float | None) -> Finding:
        score = EpssScore("CVE-1", epss, 0.5, "d") if epss is not None else None
        return Finding(Dependency("p", "1"), Advisory(vid, (), "p"), epss=score)

    ranked = rank_by_epss([finding("a", None), finding("b", 0.1), finding("c", 0.9)])
    assert [r.finding.advisory.id for r in ranked] == ["c", "b", "a"]
    assert ranked[2].explanation == ["no EPSS score (sorted last)"]
