"""End-to-end orchestration: dependencies -> advisories -> enrichment -> reachability -> ranking.

PLUMBING glue around the core modules (reachability.*, scoring).
"""

from __future__ import annotations

import json
import logging
from collections.abc import Callable, Sequence
from dataclasses import dataclass, replace
from datetime import UTC, date, datetime
from pathlib import Path

from packaging.version import Version

from vulnrank import __version__
from vulnrank.baseline import rank_by_cvss, rank_by_epss
from vulnrank.cache import DiskCache
from vulnrank.clients import make_http_client
from vulnrank.clients.epss import EpssClient
from vulnrank.clients.kev import KevClient
from vulnrank.clients.nvd import NvdClient
from vulnrank.clients.osv import OsvClient, merge_advisories, to_advisory
from vulnrank.config import Settings
from vulnrank.deps import discover_dependencies
from vulnrank.explain import add_context
from vulnrank.ids import alias_groups
from vulnrank.import_names import import_names_for, is_guess
from vulnrank.models import (
    Advisory,
    Dependency,
    DepKind,
    Finding,
    Reachability,
    Report,
    ScoredFinding,
)
from vulnrank.output import next_fix
from vulnrank.reachability.analyze import analyze_advisory
from vulnrank.reachability.callgraph import build_call_graph
from vulnrank.reachability.imports import project_imports
from vulnrank.reachability.project import index_project
from vulnrank.scoring import rank
from vulnrank.sources.pip_audit import parse_output, run_pip_audit
from vulnrank.symbols import load_symbol_db, symbols_for

log = logging.getLogger(__name__)

EPSS_START = "2021-04-14"  # first day with published scores

RANKINGS: dict[str, Callable[[Sequence[Finding]], list[ScoredFinding]]] = {
    "vulnrank": rank,
    "cvss-baseline": rank_by_cvss,
    "epss-baseline": rank_by_epss,
}


@dataclass(slots=True)
class Clients:
    osv: OsvClient
    epss: EpssClient
    kev: KevClient
    nvd: NvdClient | None = None


def default_clients(settings: Settings) -> Clients:
    http = make_http_client(settings)
    cache = DiskCache(settings.cache_dir)
    return Clients(
        osv=OsvClient(http, cache, settings.osv_base_url, settings.ttl_osv, settings.offline),
        epss=EpssClient(
            http,
            cache,
            settings.epss_api_url,
            settings.ttl_epss,
            settings.offline,
            settings.epss_csv_dir,
        ),
        kev=KevClient(http, cache, settings.kev_url, settings.ttl_kev, settings.offline),
        nvd=NvdClient(
            http,
            cache,
            settings.nvd_api_url,
            settings.nvd_api_key,
            settings.ttl_nvd,
            settings.offline,
        ),
    )


def _advisories_for(dep: Dependency, ids: list[str], osv: OsvClient) -> list[Advisory]:
    records = [to_advisory(osv.get_vuln(i), dep.name) for i in dict.fromkeys(ids)]
    by_id = {a.id: a for a in records}
    merged: list[Advisory] = []
    for group in alias_groups((a.id, a.aliases) for a in records):
        members = [by_id[i] for i in sorted(group) if i in by_id]
        if members:
            advisory = merge_advisories(members)
            # Records of one flaw can disagree; the highest of their answers satisfies them all.
            targets = [t for m in members if (t := next_fix(m.fixed_versions, dep.version))]
            advisory.upgrade_to = max(targets, key=Version, default=None)
            merged.append(advisory)
    return merged


def collect_findings(
    deps: list[Dependency],
    clients: Clients,
    *,
    pip_audit_ids: dict[str, list[str]] | None = None,
    as_of: str | None = None,
    use_nvd: bool = False,
    symbol_db_path: Path | None = None,
) -> list[Finding]:
    """Advisories for every dependency, enriched with symbols, EPSS, KEV and (optionally) NVD."""
    ids_by_dep = pip_audit_ids if pip_audit_ids is not None else clients.osv.query_batch(deps)
    symbol_db = load_symbol_db(symbol_db_path)
    findings: list[Finding] = []
    for dep in deps:
        ids = ids_by_dep.get(f"{dep.key}=={dep.version}", [])
        for adv in _advisories_for(dep, ids, clients.osv):
            adv.symbols = symbols_for(adv, symbol_db)
            if use_nvd and clients.nvd and adv.best_cvss() is None and adv.cve_ids:
                adv.severities = adv.severities + clients.nvd.get_severities(adv.cve_ids[0])
            findings.append(Finding(dependency=dep, advisory=adv))

    cves = {c for f in findings for c in f.advisory.cve_ids}
    epss = clients.epss.get_scores(cves, date=as_of)
    for f in findings:
        scored = [epss[c] for c in f.advisory.cve_ids if c in epss]
        f.epss = max(scored, key=lambda s: s.epss) if scored else None
        for c in f.advisory.cve_ids:
            entry = clients.kev.lookup(c, as_of=as_of)
            if entry:
                f.kev = entry
                break
    return findings


def run_reachability(project_root: Path, findings: list[Finding]) -> None:
    """Fill Finding.reachability by analysing the project's own source."""

    index = index_project(project_root)
    imports = project_imports(index)
    graph = build_call_graph(index, imports)
    for f in findings:
        f.reachability = analyze_advisory(
            graph, imports, index.entry_points, f.dependency.import_names, f.advisory.symbols
        )
        if f.reachability.status is not Reachability.NOT_IMPORTED:
            continue
        if is_guess(f.dependency.name):
            f.reachability.caveats.append(
                f"looked for `import {', '.join(f.dependency.import_names)}`, a guess from the "
                "package name"
            )
        if f.dependency.kind is DepKind.TRANSITIVE:
            f.reachability.caveats.append(
                "transitive dependency: the direct dependency may use it, so this verdict "
                "says little"
            )


def check_as_of(as_of: str) -> list[str]:
    """Raise ValueError unless as_of is a past YYYY-MM-DD date; return warnings about it.

    KEV dates are compared as text, so "2023-9-01" would let entries from later in 2023 through.
    """
    try:
        valid = date.fromisoformat(as_of).isoformat() == as_of
    except ValueError:
        valid = False
    if not valid or as_of > datetime.now(UTC).date().isoformat():
        raise ValueError(f"as-of date must be a past day written YYYY-MM-DD, got {as_of!r}")
    warnings = [
        f"EPSS and KEV are as of {as_of}, but advisories are today's: some were published later"
    ]
    if as_of < EPSS_START:
        warnings.append(f"EPSS has no scores before {EPSS_START}: every score is a default")
    return warnings


def scan(
    project_root: Path,
    settings: Settings,
    *,
    clients: Clients | None = None,
    ranking: str = "vulnrank",
    as_of: str | None = None,
    use_pip_audit: bool = False,
    pip_audit_json: Path | None = None,
    use_nvd: bool = False,
    include_dev: bool = False,
    symbol_db_path: Path | None = None,
    reachability: bool = True,
    deps_file: Path | None = None,
) -> Report:
    project_root = Path(project_root)
    date_warnings = check_as_of(as_of) if as_of is not None else []
    clients = clients or default_clients(settings)
    discovered = discover_dependencies(project_root, include_dev=include_dev, deps_file=deps_file)
    warnings = [*discovered.warnings, *date_warnings]
    deps = [
        replace(d, import_names=d.import_names or import_names_for(d.name))
        for d in discovered.dependencies
    ]

    pip_ids: dict[str, list[str]] | None = None
    if pip_audit_json is not None or use_pip_audit:
        if pip_audit_json is not None:
            payload = json.loads(Path(pip_audit_json).read_text(encoding="utf-8"))
        else:
            req = next(iter(sorted(project_root.glob("requirements*.txt"))), None)
            if req is None:
                raise FileNotFoundError("--pip-audit needs a requirements*.txt in the project")
            payload = run_pip_audit(req)
        pip_ids = {}
        for v in parse_output(payload):
            pip_ids.setdefault(f"{v.package}=={v.version}", []).append(v.id)

    findings = collect_findings(
        deps,
        clients,
        pip_audit_ids=pip_ids,
        as_of=as_of,
        use_nvd=use_nvd,
        symbol_db_path=symbol_db_path,
    )
    if reachability:
        run_reachability(project_root, findings)

    ranked = RANKINGS[ranking](findings)
    if ranking == "vulnrank":
        add_context(ranked)
    return Report(
        project=project_root.resolve().name,
        generated_at=datetime.now(UTC).isoformat(timespec="seconds"),
        tool_version=__version__,
        findings=ranked,
        dependencies_scanned=len(deps),
        warnings=warnings,
        ranking=ranking,
    )
