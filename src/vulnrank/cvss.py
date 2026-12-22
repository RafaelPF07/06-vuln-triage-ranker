"""Turn CVSS vector strings into base scores. PLUMBING.

OSV stores CVSS as *vectors* ("CVSS:3.1/AV:N/AC:L/..."), never as numbers, so we compute the
base score ourselves. The arithmetic is delegated to the `cvss` package (Red Hat), which
implements the FIRST v2, v3.x and v4.0 specifications. Read the v3.1 spec section 7 once so you
can explain the formula in an interview; do not reimplement it.
"""

from __future__ import annotations

from cvss import CVSS2, CVSS3, CVSS4
from cvss.exceptions import CVSSError

from vulnrank.models import Severity, SeverityKind


def rating(score: float) -> str:
    """Qualitative rating shared by v3.x and v4.0."""
    if score == 0.0:
        return "NONE"
    if score < 4.0:
        return "LOW"
    if score < 7.0:
        return "MEDIUM"
    if score < 9.0:
        return "HIGH"
    return "CRITICAL"


def parse_vector(kind: str, vector: str) -> Severity:
    """Parse an OSV severity entry. Unknown kinds or malformed vectors give base_score=None."""
    try:
        sk = SeverityKind(kind)
    except ValueError:
        return Severity(kind=SeverityKind.GHSA_LABEL, vector=vector, base_score=None, label=kind)
    score: float | None
    try:
        if sk is SeverityKind.CVSS_V4:
            score = float(CVSS4(vector).base_score)
        elif sk is SeverityKind.CVSS_V3:
            score = float(CVSS3(vector).scores()[0])
        elif sk is SeverityKind.CVSS_V2:
            score = float(CVSS2(vector).scores()[0])
        else:
            score = None
    except (CVSSError, ValueError, KeyError):
        score = None
    return Severity(
        kind=sk,
        vector=vector,
        base_score=score,
        label=rating(score) if score is not None else None,
    )
