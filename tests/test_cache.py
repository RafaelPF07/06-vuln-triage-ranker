from pathlib import Path

from vulnrank.cache import DiskCache


class FakeClock:
    def __init__(self) -> None:
        self.t = 1_000.0

    def __call__(self) -> float:
        return self.t


def test_roundtrip_and_ttl(tmp_path: Path) -> None:
    clock = FakeClock()
    c = DiskCache(tmp_path, clock=clock)
    assert c.get("ns", "k", ttl=10) is None
    c.set("ns", "k", {"a": [1, 2]})
    assert c.get("ns", "k", ttl=10) == {"a": [1, 2]}
    clock.t += 11
    assert c.get("ns", "k", ttl=10) is None
    assert c.get("ns", "k", ttl=None) == {"a": [1, 2]}  # None = never expires


def test_get_or_fetch_calls_once(tmp_path: Path) -> None:
    c = DiskCache(tmp_path)
    calls = []

    def fetch() -> int:
        calls.append(1)
        return 42

    assert c.get_or_fetch("ns", "k", 100, fetch) == 42
    assert c.get_or_fetch("ns", "k", 100, fetch) == 42
    assert len(calls) == 1


def test_corrupt_file_is_a_miss(tmp_path: Path) -> None:
    c = DiskCache(tmp_path)
    c.set("ns", "k", 1)
    path = next(tmp_path.rglob("*.json"))
    path.write_text("{not json", encoding="utf-8")
    assert c.get("ns", "k", None) is None


def test_clear(tmp_path: Path) -> None:
    c = DiskCache(tmp_path)
    c.set("a", "1", 1)
    c.set("b", "2", 2)
    assert c.clear("a") == 1
    assert c.get("b", "2", None) == 2
    assert c.clear() == 1
