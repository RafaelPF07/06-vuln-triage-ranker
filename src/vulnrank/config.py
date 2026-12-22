"""Settings loaded from environment variables / .env. PLUMBING."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv


def _default_cache_dir() -> Path:
    base = os.environ.get("LOCALAPPDATA") or os.environ.get("XDG_CACHE_HOME")
    if base:
        return Path(base) / "vulnrank"
    return Path.home() / ".cache" / "vulnrank"


@dataclass(frozen=True, slots=True)
class Settings:
    cache_dir: Path
    offline: bool = False
    osv_base_url: str = "https://api.osv.dev"
    epss_api_url: str = "https://api.first.org/data/v1/epss"
    epss_csv_url: str = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
    kev_url: str = (
        "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    )
    nvd_api_url: str = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    nvd_api_key: str | None = None
    # Folder with dated bulk CSVs (epss_scores-YYYY-MM-DD.csv.gz). If the file for an as-of date is
    # there, it is used instead of the API.
    epss_csv_dir: Path | None = None
    # Cache lifetimes in seconds. OSV advisories change rarely; EPSS and KEV update daily.
    ttl_osv: int = 24 * 3600
    ttl_epss: int = 12 * 3600
    ttl_kev: int = 12 * 3600
    ttl_nvd: int = 7 * 24 * 3600
    http_timeout: float = 30.0
    user_agent: str = "vulnrank/0.1 (+https://github.com/; defensive SCA research tool)"


def _flag(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in {"1", "true", "yes", "on"}


def load_settings(env_file: str | Path | None = ".env") -> Settings:
    if env_file and Path(env_file).exists():
        load_dotenv(env_file, override=False)
    cache_dir = Path(os.environ.get("VULNRANK_CACHE_DIR") or _default_cache_dir())
    return Settings(
        cache_dir=cache_dir,
        offline=_flag("VULNRANK_OFFLINE"),
        nvd_api_key=os.environ.get("NVD_API_KEY") or None,
        epss_csv_dir=Path(csv_dir) if (csv_dir := os.environ.get("VULNRANK_EPSS_DIR")) else None,
    )
