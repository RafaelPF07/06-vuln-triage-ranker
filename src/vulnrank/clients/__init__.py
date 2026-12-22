"""HTTP clients for OSV, FIRST EPSS, CISA KEV and NVD. PLUMBING.

Every client takes an `httpx.Client` and a `DiskCache` in its constructor so tests can inject
`httpx.MockTransport` and a temp directory. No client ever writes outside the cache directory.
"""

from __future__ import annotations

import httpx

from vulnrank.config import Settings


class OfflineError(RuntimeError):
    """Raised when a client needs the network but VULNRANK_OFFLINE=1 and the cache is cold."""


def make_http_client(settings: Settings) -> httpx.Client:
    return httpx.Client(
        timeout=settings.http_timeout,
        headers={"User-Agent": settings.user_agent},
        follow_redirects=True,
    )
