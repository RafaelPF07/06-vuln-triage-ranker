"""End-to-end orchestration: dependencies -> advisories -> enrichment -> reachability -> ranking.

PLUMBING glue. It calls Rafael's core modules (reachability.*, scoring) and falls back cleanly
while they raise NotImplementedError, so the CLI works from day one with a CVSS-only ranking.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path

from vulnrank import __version__
from vulnrank.baseline import rank_by_cvss
from vulnrank.cache import DiskCache
from vulnrank.clients import make_http_client
from vulnrank.clients.epss import EpssClient
from vulnrank.clients.kev import KevClient
from vulnrank.clients.nvd import NvdClient
from vulnrank.clients.osv import OsvClient, merge_advisories, to_advisory
from vulnrank.config import Settings
from vulnrank.deps import discover_dependencies
from vulnrank.ids import alias_groups
from vulnrank.import_names import import_names_for
from vulnrank.models import (
    Advisory,
    Dependency,
    DepKind,
    Finding,
    Reachability,
    ReachabilityResult,
    Report,
)
from vulnrank.sources.pip_audit import parse_output, run_pip_audit
from vulnrank.symbols import load_symbol_db, symbols_for

log = logging.getLogger(__name__)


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
        epss=EpssClient(http, cache, settings.epss_api_url, settings.ttl_epss, settings.offline),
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
            merged.append(merge_advisories(members))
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


def run_reachability(project_root: Path, findings: list[Finding], warnings: list[str]) -> None:
    """Fill Finding.reachability using Rafael's core modules, or mark UNKNOWN until they exist."""
    from vulnrank.reachability.analyze import analyze_advisory
    from vulnrank.reachability.callgraph import build_call_graph
    from vulnrank.reachability.imports import collect_imports, collect_imports_text
    from vulnrank.reachability.project import index_project

    try:
        index = index_project(project_root)
        imports = {
            name: collect_imports(m.source, name, m.is_package)
            if m.tree is not None
            else collect_imports_text(m.source, name)
            for name, m in index.modules.items()
        }
        graph = build_call_graph(index, imports)
        for f in findings:
            f.reachability = analyze_advisory(
                graph, imports, index.entry_points, f.dependency.import_names, f.advisory.symbols
            )
            if (
                f.reachability.status is Reachability.NOT_IMPORTED
                and f.dependency.kind is DepKind.TRANSITIVE
            ):
                f.reachability.caveats.append(
                    "transitive dependency: the direct dependency may use it, so this verdict "
                    "says little"
                )
    except NotImplementedError:
        warnings.append("Reachability analysis is not implemented yet: every finding is 'unknown'.")
        for f in findings:
            f.reachability = ReachabilityResult(
                Reachability.UNKNOWN, caveats=["reachability analysis not implemented"]
            )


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
) -> Report:
    project_root = Path(project_root)
    clients = clients or default_clients(settings)
    discovered = discover_dependencies(project_root, include_dev=include_dev)
    warnings = list(discovered.warnings)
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
        run_reachability(project_root, findings, warnings)

    used = ranking
    if ranking == "cvss-baseline":
        ranked = rank_by_cvss(findings)
    else:
        from vulnrank.scoring import rank

        try:
            ranked = rank(findings)
        except NotImplementedError:
            warnings.append("Scoring model is not implemented yet: ranked by CVSS only.")
            ranked = rank_by_cvss(findings)
            used = "cvss-baseline (fallback)"

    return Report(
        project=str(project_root.name),
        generated_at=datetime.now(UTC).isoformat(timespec="seconds"),
        tool_version=__version__,
        findings=ranked,
        dependencies_scanned=len(deps),
        warnings=warnings,
        ranking=used,
    )
