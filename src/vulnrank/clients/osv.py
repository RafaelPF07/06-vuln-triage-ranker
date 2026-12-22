"""OSV.dev client. PLUMBING.

Endpoints (verified 2026-10-21 against https://google.github.io/osv.dev/api/ and live calls):
  POST https://api.osv.dev/v1/querybatch   body {"queries": [{"package": {"name", "ecosystem"}, "version"}]}
       -> {"results": [{"vulns": [{"id", "modified"}], "next_page_token"?}]}   (IDs only, in input order)
  GET  https://api.osv.dev/v1/vulns/{id}   -> full OSV record
No API key. The docs state "Currently there are no limits on the API" but ask for reasonable use.
Pagination: a result carries next_page_token when one query has >1,000 vulns or the batch >3,000.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from typing import Any

import httpx

from vulnrank.cache import DiskCache
from vulnrank.clients import OfflineError
from vulnrank.cvss import parse_vector
from vulnrank.models import (
    Advisory,
    Dependency,
    Severity,
    SeverityKind,
    VulnerableSymbol,
    normalise_name,
)

ECOSYSTEM = "PyPI"
BATCH_SIZE = 500  # the docs give no maximum; 500 keeps request bodies small


class OsvClient:
    def __init__(
        self,
        http: httpx.Client,
        cache: DiskCache,
        base_url: str = "https://api.osv.dev",
        ttl: int = 24 * 3600,
        offline: bool = False,
    ) -> None:
        self.http = http
        self.cache = cache
        self.base_url = base_url.rstrip("/")
        self.ttl = ttl
        self.offline = offline

    # ---- network -------------------------------------------------------------------------

    def query_batch(self, deps: Sequence[Dependency]) -> dict[str, list[str]]:
        """Return {dependency key -> [vuln ids]} for every dependency (empty list if clean)."""
        out: dict[str, list[str]] = {}
        for start in range(0, len(deps), BATCH_SIZE):
            chunk = list(deps[start : start + BATCH_SIZE])
            for dep, ids in zip(chunk, self._query_chunk(chunk), strict=True):
                out.setdefault(f"{dep.key}=={dep.version}", []).extend(ids)
        return out

    def _query_chunk(self, chunk: list[Dependency]) -> list[list[str]]:
        cache_key = "|".join(f"{d.key}=={d.version}" for d in chunk)
        cached = self.cache.get("osv-batch", cache_key, None if self.offline else self.ttl)
        if cached is not None:
            return [list(x) for x in cached]
        if self.offline:
            raise OfflineError("OSV batch query not cached and offline mode is on")

        queries: list[dict[str, Any]] = [
            {"package": {"name": d.key, "ecosystem": ECOSYSTEM}, "version": d.version}
            for d in chunk
        ]
        ids: list[list[str]] = [[] for _ in chunk]
        pending = list(range(len(chunk)))
        tokens: dict[int, str] = {}
        while pending:
            body = {
                "queries": [
                    dict(queries[i], **({"page_token": tokens[i]} if i in tokens else {}))
                    for i in pending
                ]
            }
            resp = self.http.post(f"{self.base_url}/v1/querybatch", json=body)
            resp.raise_for_status()
            results = resp.json().get("results", [])
            next_pending: list[int] = []
            for i, res in zip(pending, results, strict=True):
                ids[i].extend(v["id"] for v in res.get("vulns", []) or [])
                tok = res.get("next_page_token")
                if tok:
                    tokens[i] = tok
                    next_pending.append(i)
            pending = next_pending
        self.cache.set("osv-batch", cache_key, ids)
        return ids

    def get_vuln(self, vuln_id: str) -> dict[str, Any]:
        cached = self.cache.get("osv-vuln", vuln_id, None if self.offline else self.ttl)
        if cached is not None:
            return dict(cached)
        if self.offline:
            raise OfflineError(f"OSV record {vuln_id} not cached and offline mode is on")
        resp = self.http.get(f"{self.base_url}/v1/vulns/{vuln_id}")
        resp.raise_for_status()
        data: dict[str, Any] = resp.json()
        self.cache.set("osv-vuln", vuln_id, data)
        return data


# ---- parsing (pure functions, no I/O) -----------------------------------------------------


def _pypi_affected(record: dict[str, Any], package: str) -> list[dict[str, Any]]:
    """affected[] entries for this PyPI package only.

    Some advisories cover several ecosystems (the libwebp CVE-2023-4863 record lists crates.io,
    npm, NuGet and PyPI packages). Taking fix versions from the wrong entry is a classic bug.
    """
    key = normalise_name(package)
    return [
        a
        for a in record.get("affected", []) or []
        if (a.get("package") or {}).get("ecosystem") == ECOSYSTEM
        and normalise_name((a.get("package") or {}).get("name", "")) == key
    ]


def fixed_versions(record: dict[str, Any], package: str) -> tuple[str, ...]:
    fixed: list[str] = []
    for aff in _pypi_affected(record, package):
        for rng in aff.get("ranges", []) or []:
            if rng.get("type") == "GIT":  # GIT ranges hold commit SHAs, not release versions
                continue
            for ev in rng.get("events", []) or []:
                if "fixed" in ev and ev["fixed"] not in fixed:
                    fixed.append(ev["fixed"])
    return tuple(fixed)


def severities(record: dict[str, Any], package: str) -> tuple[Severity, ...]:
    out: list[Severity] = []
    raw: list[dict[str, Any]] = list(record.get("severity", []) or [])
    for aff in _pypi_affected(record, package):
        raw.extend(aff.get("severity", []) or [])  # schema >=1.5 allows per-package severity
    seen: set[str] = set()
    for entry in raw:
        vec = entry.get("score", "")
        if vec in seen:
            continue
        seen.add(vec)
        out.append(parse_vector(entry.get("type", ""), vec))
    label = (record.get("database_specific") or {}).get("severity")
    if label:
        out.append(Severity(SeverityKind.GHSA_LABEL, None, None, label=str(label)))
    return tuple(out)


def symbols(record: dict[str, Any], package: str) -> tuple[VulnerableSymbol, ...]:
    """Affected symbols from affected[].ecosystem_specific.imports, if the record has them.

    The PyPA advisory-database README documents this shape:
        "imports": [{"attribute": "ImageFont", "modules": ["PIL"]}]
    In practice almost no PyPI records carry it (0 of 221 records sampled on 2026-10-21 for
    pillow, jinja2, pyyaml, requests, urllib3, django). That is why symbols.toml exists.
    """
    out: list[VulnerableSymbol] = []
    for aff in _pypi_affected(record, package):
        eco = aff.get("ecosystem_specific") or {}
        for imp in eco.get("imports", []) or []:
            attr = imp.get("attribute")
            for mod in imp.get("modules", []) or []:
                out.append(VulnerableSymbol(f"{mod}.{attr}" if attr else mod, source="osv"))
    return tuple(out)


def to_advisory(record: dict[str, Any], package: str) -> Advisory:
    db = record.get("database_specific") or {}
    return Advisory(
        id=record["id"],
        aliases=tuple(sorted(set(record.get("aliases", []) or []))),
        package=normalise_name(package),
        summary=record.get("summary", "") or "",
        details=record.get("details", "") or "",
        fixed_versions=fixed_versions(record, package),
        severities=severities(record, package),
        cwe_ids=tuple(db.get("cwe_ids", []) or []),
        published=record.get("published"),
        modified=record.get("modified"),
        symbols=symbols(record, package),
        references=tuple(r.get("url", "") for r in record.get("references", []) or []),
    )


def merge_advisories(advisories: Iterable[Advisory]) -> Advisory:
    """Merge records that are aliases of one another (e.g. GHSA + PYSEC for the same CVE).

    Keeps the preferred ID, unions aliases/fixes/severities/symbols, keeps the longest text.
    """
    from vulnrank.ids import preferred_id

    items = list(advisories)
    if not items:
        raise ValueError("nothing to merge")
    all_ids = {a.id for a in items} | {x for a in items for x in a.aliases}
    best = preferred_id(all_ids)
    base = next((a for a in items if a.id == best), items[0])
    sev: dict[tuple[str, str | None, str | None], Severity] = {}
    for a in items:
        for s in a.severities:
            sev.setdefault((s.kind.value, s.vector, s.label), s)
    syms = {s.qualname: s for a in items for s in a.symbols}
    return Advisory(
        id=best,
        aliases=tuple(sorted(all_ids - {best})),
        package=base.package,
        summary=max((a.summary for a in items), key=len),
        details=max((a.details for a in items), key=len),
        fixed_versions=tuple(dict.fromkeys(v for a in items for v in a.fixed_versions)),
        severities=tuple(sev.values()),
        cwe_ids=tuple(sorted({c for a in items for c in a.cwe_ids})),
        published=min((a.published for a in items if a.published), default=None),
        modified=max((a.modified for a in items if a.modified), default=None),
        symbols=tuple(syms.values()),
        references=tuple(dict.fromkeys(r for a in items for r in a.references)),
    )
