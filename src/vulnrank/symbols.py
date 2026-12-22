"""Vulnerable-symbol database: which functions/classes each advisory affects. PLUMBING (loader).

The *data* in symbols.toml is research work. Every entry must cite the fix commit or advisory
text it was derived from. Rafael curates entries; Claude may draft them but must show the
evidence (link to the fix diff) for each one.

Why this file exists: OSV's schema has no standard "affected functions" field. The PyPA
advisory database supports `affected[].ecosystem_specific.imports` but, in a sample of 221 OSV
records for six popular packages taken on 2026-10-21, none carried it. Go's vulndb is the
ecosystem that does this well. Without symbols, the best reachability can say is "imported".

TOML shape (one table per advisory, keyed by any of its IDs):

    ["GHSA-8q59-q68h-6hv4"]
    package = "pyyaml"
    symbols = ["yaml.load", "yaml.full_load", "yaml.load_all", "yaml.full_load_all", "yaml.FullLoader"]
    evidence = "https://github.com/yaml/pyyaml/... (fix) / advisory text"
    confidence = "high"   # high | medium | low
"""

from __future__ import annotations

import tomllib
from dataclasses import dataclass
from importlib import resources
from pathlib import Path

from vulnrank.models import Advisory, VulnerableSymbol, normalise_name


@dataclass(frozen=True, slots=True)
class SymbolEntry:
    advisory_id: str
    package: str
    symbols: tuple[str, ...]
    evidence: str
    confidence: str


def load_symbol_db(path: Path | None = None) -> dict[str, SymbolEntry]:
    """Load symbols.toml. Default: the copy shipped inside the package."""
    if path is None:
        text = resources.files("vulnrank.data").joinpath("symbols.toml").read_text(encoding="utf-8")
    else:
        text = Path(path).read_text(encoding="utf-8")
    raw = tomllib.loads(text)
    out: dict[str, SymbolEntry] = {}
    for adv_id, entry in raw.items():
        out[adv_id] = SymbolEntry(
            advisory_id=adv_id,
            package=normalise_name(entry["package"]),
            symbols=tuple(entry.get("symbols", [])),
            evidence=entry.get("evidence", ""),
            confidence=entry.get("confidence", "low"),
        )
    return out


def symbols_for(advisory: Advisory, db: dict[str, SymbolEntry]) -> tuple[VulnerableSymbol, ...]:
    """OSV-provided symbols first, then curated ones matched on any alias."""
    found: dict[str, VulnerableSymbol] = {s.qualname: s for s in advisory.symbols}
    for vid in (advisory.id, *advisory.aliases):
        entry = db.get(vid)
        if entry and entry.package == advisory.package:
            for q in entry.symbols:
                found.setdefault(q, VulnerableSymbol(q, source="curated"))
    return tuple(found.values())
