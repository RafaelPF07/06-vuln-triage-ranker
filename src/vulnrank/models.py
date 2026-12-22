"""Data model shared by every stage of the pipeline.

PLUMBING. Claude may edit freely, but keep the field names stable: the JSON and SARIF
formatters, the evaluation harness and Rafael's core modules all depend on them.

Flow of types:

    Dependency  --(OSV / pip-audit)-->  Advisory
    Advisory + EpssScore + KevEntry + Severity  -->  Finding
    Finding + ReachabilityResult  --(scoring.py, CORE)-->  ScoredFinding
    list[ScoredFinding]  -->  Report
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import StrEnum
from typing import Any

from packaging.utils import canonicalize_name


def normalise_name(name: str) -> str:
    """PEP 503 normalisation: 'PyYAML', 'pyyaml', 'Py_YAML' all become 'pyyaml'."""
    return str(canonicalize_name(name))


class DepKind(StrEnum):
    DIRECT = "direct"
    TRANSITIVE = "transitive"
    UNKNOWN = "unknown"  # e.g. a flat requirements.txt from `pip freeze` with no graph


@dataclass(frozen=True, slots=True)
class Dependency:
    """One installed (or locked) distribution.

    `depth` is the shortest number of edges from the project root: 1 = direct, 2+ = transitive,
    0 = unknown. `via` is one shortest path from a direct dependency, e.g. ("flask", "jinja2").
    `import_names` are top-level module names the distribution provides when they differ from
    the distribution name (PyYAML -> yaml, Pillow -> PIL). Empty tuple means "not looked up".
    """

    name: str
    version: str
    kind: DepKind = DepKind.UNKNOWN
    depth: int = 0
    via: tuple[str, ...] = ()
    source_file: str | None = None
    import_names: tuple[str, ...] = ()

    @property
    def key(self) -> str:
        return normalise_name(self.name)


class SeverityKind(StrEnum):
    CVSS_V2 = "CVSS_V2"
    CVSS_V3 = "CVSS_V3"
    CVSS_V4 = "CVSS_V4"
    GHSA_LABEL = "GHSA_LABEL"  # database_specific.severity, e.g. "MODERATE"; no number


@dataclass(frozen=True, slots=True)
class Severity:
    kind: SeverityKind
    vector: str | None  # e.g. "CVSS:3.1/AV:N/AC:L/..." (None for GHSA_LABEL)
    base_score: float | None  # 0.0-10.0, computed from the vector by vulnrank.cvss
    label: str | None = None  # NONE/LOW/MEDIUM/HIGH/CRITICAL or the GHSA label


@dataclass(frozen=True, slots=True)
class VulnerableSymbol:
    """A function, class or module that the advisory says contains the flaw.

    `qualname` is a dotted import path as the *consumer* would write it, e.g. "yaml.load" or
    "PIL.ImageFont.truetype". `source` says where we got it: "osv" (ecosystem_specific.imports),
    "curated" (our own symbols.toml) or "none".
    """

    qualname: str
    source: str = "curated"


@dataclass(slots=True)
class Advisory:
    """One vulnerability affecting one package, after alias de-duplication."""

    id: str  # preferred ID, see ids.preferred_id (GHSA > PYSEC > CVE ordering is a choice, see DECISIONS.md)
    aliases: tuple[str, ...]
    package: str  # normalised distribution name
    summary: str = ""
    details: str = ""
    fixed_versions: tuple[str, ...] = ()
    severities: tuple[Severity, ...] = ()
    cwe_ids: tuple[str, ...] = ()
    published: str | None = None
    modified: str | None = None
    symbols: tuple[VulnerableSymbol, ...] = ()
    references: tuple[str, ...] = ()
    # Lowest version that fixes the installed one, per advisory record; set by the pipeline.
    upgrade_to: str | None = None

    @property
    def cve_ids(self) -> tuple[str, ...]:
        ids = [self.id, *self.aliases]
        return tuple(sorted({i for i in ids if i.startswith("CVE-")}))

    def best_cvss(self) -> Severity | None:
        """Highest-version CVSS with a numeric score (v4 > v3 > v2)."""
        order = {SeverityKind.CVSS_V4: 3, SeverityKind.CVSS_V3: 2, SeverityKind.CVSS_V2: 1}
        scored = [s for s in self.severities if s.base_score is not None and s.kind in order]
        if not scored:
            return None
        return max(scored, key=lambda s: order[s.kind])


@dataclass(frozen=True, slots=True)
class EpssScore:
    cve: str
    epss: float  # probability of exploitation activity in the next 30 days, 0-1
    percentile: float  # rank among all scored CVEs, 0-1
    date: str  # score date, YYYY-MM-DD
    model_version: str | None = None


@dataclass(frozen=True, slots=True)
class KevEntry:
    cve: str
    vendor_project: str
    product: str
    name: str
    date_added: str
    due_date: str
    known_ransomware: str  # "Known" or "Unknown"
    cwes: tuple[str, ...] = ()


class Reachability(StrEnum):
    """Outcome of the static reachability check, ordered from most to least alarming."""

    REACHABLE = "reachable"  # a call path from an entry point to a vulnerable symbol exists
    IMPORTED = "imported"  # package imported, vulnerable symbol not reached (or symbol unknown)
    NOT_IMPORTED = "not_imported"  # project code never imports the package
    UNKNOWN = "unknown"  # analysis not run, failed, or blind spot (dynamic import, plugin, etc.)


@dataclass(slots=True)
class ReachabilityResult:
    status: Reachability
    # Each path is a list of qualified names from an entry point to the vulnerable symbol,
    # e.g. ["sampleapp.cli.main", "sampleapp.config.load_config", "yaml.load"].
    paths: list[list[str]] = field(default_factory=list)
    # Where in the project the vulnerable symbol (or the import) appears: (relative path, line).
    sites: list[tuple[str, int]] = field(default_factory=list)
    # Human-readable reasons the analysis may be wrong for this finding.
    caveats: list[str] = field(default_factory=list)


@dataclass(slots=True)
class Finding:
    """Everything known about one advisory in one dependency, before scoring."""

    dependency: Dependency
    advisory: Advisory
    epss: EpssScore | None = None
    kev: KevEntry | None = None
    reachability: ReachabilityResult = field(
        default_factory=lambda: ReachabilityResult(Reachability.UNKNOWN)
    )

    @property
    def cvss_score(self) -> float | None:
        best = self.advisory.best_cvss()
        return best.base_score if best else None


@dataclass(slots=True)
class ScoredFinding:
    finding: Finding
    score: float
    rank: int = 0
    # Ordered, human-readable explanation of each factor's contribution, e.g.
    # ["KEV: listed 2023-09-13 (+tier 1)", "EPSS 0.9998 (p99.98)", "reachable via main -> ..."]
    explanation: list[str] = field(default_factory=list)
    # Factor name -> value actually used in the formula (for JSON output and evaluation).
    components: dict[str, float] = field(default_factory=dict)
    # Its place compared with the rest of the list, see explain.py. Empty for the baselines.
    context: list[str] = field(default_factory=list)


@dataclass(slots=True)
class Report:
    project: str
    generated_at: str
    tool_version: str
    findings: list[ScoredFinding]
    dependencies_scanned: int
    warnings: list[str] = field(default_factory=list)
    ranking: str = "vulnrank"  # or "cvss-baseline"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
