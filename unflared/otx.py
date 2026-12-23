"""Passive DNS via AlienVault OTX.

Historical resolutions are one of the best origin-leak sources: a subdomain
that pointed straight at the origin last year may be proxied today, but the
old A record still names the server. OTX's passive_dns endpoint returns those
historical (address, hostname) pairs.

OTX now requires a (free) API key - get one at https://otx.alienvault.com
(avatar -> Settings -> API Key). Provide it via --otx-key or OTX_API_KEY.
Without a key this source is skipped cleanly.

Historical IPs are verified like any other candidate, but findings carry a
"historical" tag so you know the DNS link is from the past, not live.
"""
from __future__ import annotations

import os

import httpx

TIMEOUT = 20.0


def get_key(cli_key: str | None = None) -> str | None:
    return cli_key or os.environ.get("OTX_API_KEY") or None


async def passive_dns(domain: str, key: str | None = None) -> dict:
    """Returns {"ips": [...], "hosts": [...], "records": n, "error": str|None}."""
    key = get_key(key)
    if not key:
        return {"ips": [], "hosts": [], "records": 0,
                "error": "otx: no API key (set OTX_API_KEY) - passive DNS skipped"}
    try:
        async with httpx.AsyncClient(timeout=TIMEOUT, follow_redirects=True,
                                     headers={"X-OTX-API-KEY": key}) as c:
            r = await c.get(
                f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns")
        if r.status_code == 401 or r.status_code == 403:
            return {"ips": [], "hosts": [], "records": 0,
                    "error": "otx: invalid/missing API key - passive DNS skipped"}
        if r.status_code != 200:
            return {"ips": [], "hosts": [], "records": 0,
                    "error": f"otx: HTTP {r.status_code}"}
        rows = r.json().get("passive_dns") or []
        ips, hosts = set(), set()
        for row in rows:
            addr = (row.get("address") or "").strip()
            host = (row.get("hostname") or "").strip().lower().rstrip(".")
            rtype = (row.get("record_type") or "").upper()
            if rtype in ("A", "AAAA") and addr:
                ips.add(addr)
            if host and host.endswith(domain) and host != domain:
                hosts.add(host)
        return {"ips": sorted(ips), "hosts": sorted(hosts),
                "records": len(rows), "error": None}
    except Exception as e:
        return {"ips": [], "hosts": [], "records": 0,
                "error": f"otx: {type(e).__name__}"}
