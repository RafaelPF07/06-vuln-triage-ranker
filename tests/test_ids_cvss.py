import pytest

from vulnrank.cvss import parse_vector, rating
from vulnrank.ids import alias_groups, id_kind, preferred_id
from vulnrank.models import SeverityKind


def test_id_kind() -> None:
    assert id_kind("CVE-2020-14343") == "CVE"
    assert id_kind("GHSA-8q59-q68h-6hv4") == "GHSA"
    assert id_kind("PYSEC-2021-142") == "PYSEC"
    assert id_kind("RUSTSEC-2023-0060") == "RUSTSEC"


def test_preferred_id_prefers_ghsa() -> None:
    assert (
        preferred_id(["CVE-2020-14343", "PYSEC-2021-142", "GHSA-8q59-q68h-6hv4"])
        == "GHSA-8q59-q68h-6hv4"
    )
    assert preferred_id(["CVE-2020-14343", "PYSEC-2021-142"]) == "PYSEC-2021-142"


def test_alias_groups_transitive() -> None:
    groups = alias_groups(
        [
            ("PYSEC-2021-142", ["CVE-2020-14343", "GHSA-8q59-q68h-6hv4"]),
            ("GHSA-8q59-q68h-6hv4", ["CVE-2020-14343"]),
            ("GHSA-6757-jp84-gxfx", ["CVE-2020-1747"]),
        ]
    )
    assert {"PYSEC-2021-142", "CVE-2020-14343", "GHSA-8q59-q68h-6hv4"} in groups
    assert len(groups) == 2


@pytest.mark.parametrize(
    ("kind", "vector", "score"),
    [
        ("CVSS_V3", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
        ("CVSS_V3", "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N", 5.4),
        ("CVSS_V3", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", 7.5),
        ("CVSS_V4", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 9.3),
    ],
)
def test_parse_vector_scores(kind: str, vector: str, score: float) -> None:
    sev = parse_vector(kind, vector)
    assert sev.base_score == pytest.approx(score)
    assert sev.kind is SeverityKind(kind)


def test_bad_vector_gives_none() -> None:
    assert parse_vector("CVSS_V3", "CVSS:3.1/garbage").base_score is None


def test_rating_bands() -> None:
    assert [rating(x) for x in (0.0, 3.9, 4.0, 6.9, 7.0, 8.9, 9.0)] == [
        "NONE", "LOW", "MEDIUM", "MEDIUM", "HIGH", "HIGH", "CRITICAL",
    ]  # fmt: skip
