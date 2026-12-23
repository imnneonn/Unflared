"""Shodan integration (API key required for searches).

Three uses:
  - ssl cert search: IPs whose TLS certificates mention the domain, even when
    no DNS record points at them (ssl:"domain")
  - favicon search:  IPs serving the domain's exact favicon hash
    (http.favicon.hash:<hash>)
  - InternetDB:      free, keyless enrichment (open ports / CPEs / hostnames)
    for IPs we already confirmed exposed

Without a key the searches are skipped cleanly; InternetDB still works.
Key comes from --shodan-key or SHODAN_API_KEY.
"""
from __future__ import annotations

import os

import httpx

TIMEOUT = 20.0
API = "https://api.shodan.io"


def get_key(cli_key: str | None = None) -> str | None:
    return cli_key or os.environ.get("SHODAN_API_KEY") or None


async def cert_search(domain: str, key: str) -> tuple[list[dict], str | None]:
    """IPs presenting certificates that mention the domain.
    Returns (results, error_note). One page (100 hits) to conserve credits."""
    try:
        async with httpx.AsyncClient(timeout=TIMEOUT) as c:
            r = await c.get(f"{API}/shodan/host/search", params={
                "key": key,
                "query": f'ssl:"{domain}"',
                "fields": "ip_str,port,hostnames,ssl",
                "minify": "true",
            })
        if r.status_code == 401:
            return [], "shodan: invalid API key"
        if r.status_code in (402, 403):
            return [], "shodan: search requires credits/upgrade - cert search skipped"
        if r.status_code != 200:
            return [], f"shodan: HTTP {r.status_code}"
        matches = r.json().get("matches") or []
        out = []
        for m in matches:
            out.append({
                "ip": m.get("ip_str"),
                "port": m.get("port"),
                "hostnames": m.get("hostnames") or [],
                "source": "shodan-cert",
            })
        return out, None
    except Exception as e:
        return [], f"shodan: {type(e).__name__}"


async def favicon_search(favicon_hash: int, key: str) -> tuple[list[str], str | None]:
    """IPs serving this exact favicon (Shodan http.favicon.hash)."""
    try:
        async with httpx.AsyncClient(timeout=TIMEOUT) as c:
            r = await c.get(f"{API}/shodan/host/search", params={
                "key": key,
                "query": f"http.favicon.hash:{favicon_hash}",
                "fields": "ip_str,port",
                "minify": "true",
            })
        if r.status_code == 401:
            return [], "shodan: invalid API key"
        if r.status_code in (402, 403):
            return [], "shodan: search requires credits/upgrade - favicon search skipped"
        if r.status_code != 200:
            return [], f"shodan: HTTP {r.status_code}"
        ips = sorted({m.get("ip_str") for m in (r.json().get("matches") or [])
                      if m.get("ip_str")})
        return ips, None
    except Exception as e:
        return [], f"shodan: {type(e).__name__}"


async def internetdb(ip: str) -> dict:
    """Free keyless enrichment: ports, cpes, hostnames, vulns."""
    try:
        async with httpx.AsyncClient(timeout=TIMEOUT) as c:
            r = await c.get(f"https://internetdb.shodan.io/{ip}")
        if r.status_code == 200:
            d = r.json()
            return {
                "ports": d.get("ports") or [],
                "cpes": d.get("cpes") or [],
                "hostnames": d.get("hostnames") or [],
                "vulns": d.get("vulns") or [],
            }
    except Exception:
        pass
    return {}
