"""Pluggable passive-DNS / search-engine sources (v2.5).

Each source is a small async function returning hostnames and/or IPs.
Keyless sources (RapidDNS, HackerTarget) always run; keyed sources activate
when their environment variable is set:

    SECURITYTRAILS_API_KEY   SecurityTrails subdomain enumeration
    VT_API_KEY               VirusTotal subdomains
    CENSYS_API_ID/SECRET     Censys certificate search
    ZOOMEYE_API_KEY          ZoomEye cert + iconhash search
    FOFA_EMAIL/FOFA_KEY      FOFA cert + icon_hash search

Every source fails soft: an error becomes a note, never a scan failure.
"""
from __future__ import annotations

import asyncio
import base64
import os
import re

import httpx

TIMEOUT = 20.0


def _env(*names: str) -> str | None:
    for n in names:
        v = os.environ.get(n)
        if v:
            return v
    return None


def enabled_sources() -> list[str]:
    out = ["rapiddns", "hackertarget"]
    if _env("SECURITYTRAILS_API_KEY"):
        out.append("securitytrails")
    if _env("VT_API_KEY"):
        out.append("virustotal")
    if _env("CENSYS_API_ID") and _env("CENSYS_API_SECRET"):
        out.append("censys")
    if _env("ZOOMEYE_API_KEY"):
        out.append("zoomeye")
    if _env("FOFA_EMAIL") and _env("FOFA_KEY"):
        out.append("fofa")
    return out


def _hosts_under(names, domain: str) -> list[str]:
    out = set()
    for n in names:
        n = (n or "").strip().lower().lstrip("*.").rstrip(".")
        if n and n.endswith(domain) and n != domain and " " not in n:
            out.add(n)
    return sorted(out)


async def _rapiddns(domain: str) -> dict:
    async with httpx.AsyncClient(timeout=TIMEOUT, follow_redirects=True) as c:
        r = await c.get(f"https://rapiddns.io/subdomain/{domain}",
                        params={"full": "1"})
    r.raise_for_status()
    names = re.findall(r"([a-z0-9][a-z0-9.-]*\." + re.escape(domain) + r")",
                       r.text.lower())
    hosts = _hosts_under(names, domain)
    return {"hosts": hosts, "ips": [], "records": len(hosts)}


async def _hackertarget(domain: str) -> dict:
    async with httpx.AsyncClient(timeout=TIMEOUT) as c:
        r = await c.get("https://api.hackertarget.com/hostsearch/",
                        params={"q": domain})
    r.raise_for_status()
    text = r.text
    if "error" in text.lower() and "api" in text.lower():
        raise ValueError(text.strip()[:80])
    hosts, ips = set(), set()
    for line in text.splitlines():
        parts = line.split(",")
        if len(parts) >= 2:
            h = parts[0].strip().lower()
            if h.endswith(domain):
                hosts.add(h)
            ip = parts[1].strip()
            if re.match(r"^[0-9a-fA-F:.]+$", ip):
                ips.add(ip)
    return {"hosts": sorted(hosts), "ips": sorted(ips), "records": len(hosts)}


async def _securitytrails(domain: str) -> dict:
    key = _env("SECURITYTRAILS_API_KEY")
    async with httpx.AsyncClient(timeout=TIMEOUT,
                                 headers={"APIKEY": key}) as c:
        r = await c.get(f"https://api.securitytrails.com/v1/domain/{domain}/subdomains")
    r.raise_for_status()
    subs = r.json().get("subdomains") or []
    hosts = _hosts_under([f"{s}.{domain}" for s in subs], domain)
    return {"hosts": hosts, "ips": [], "records": len(hosts)}


async def _virustotal(domain: str) -> dict:
    key = _env("VT_API_KEY")
    async with httpx.AsyncClient(timeout=TIMEOUT,
                                 headers={"x-apikey": key}) as c:
        r = await c.get(f"https://www.virustotal.com/api/v3/domains/{domain}/subdomains",
                        params={"limit": "40"})
    r.raise_for_status()
    rows = r.json().get("data") or []
    hosts = _hosts_under([x.get("id") for x in rows], domain)
    return {"hosts": hosts, "ips": [], "records": len(hosts)}


async def _censys(domain: str) -> dict:
    auth = (_env("CENSYS_API_ID"), _env("CENSYS_API_SECRET"))
    async with httpx.AsyncClient(timeout=TIMEOUT, auth=auth) as c:
        r = await c.get("https://search.censys.io/api/v2/certificates/search",
                        params={"q": f"names: {domain}", "per_page": "50"})
    r.raise_for_status()
    hits = (r.json().get("result") or {}).get("hits") or []
    names, ips = [], set()
    for h in hits:
        names.extend(h.get("names") or [])
        if h.get("ip"):
            ips.add(h["ip"])
    return {"hosts": _hosts_under(names, domain), "ips": sorted(ips),
            "records": len(hits)}


async def _zoomeye(domain: str, favicon_hash: int | None) -> dict:
    key = _env("ZOOMEYE_API_KEY")
    ips = set()
    queries = [f'ssl:"{domain}"']
    if favicon_hash is not None:
        queries.append(f"iconhash:{favicon_hash}")
    async with httpx.AsyncClient(timeout=TIMEOUT,
                                 headers={"API-KEY": key}) as c:
        for q in queries:
            r = await c.get("https://api.zoomeye.org/host/search",
                            params={"query": q, "page": "1"})
            if r.status_code != 200:
                continue
            for m in r.json().get("matches") or []:
                if m.get("ip"):
                    ips.add(m["ip"])
    return {"hosts": [], "ips": sorted(ips), "records": len(ips)}


async def _fofa(domain: str, favicon_hash: int | None) -> dict:
    email, key = _env("FOFA_EMAIL"), _env("FOFA_KEY")
    ips = set()
    queries = [f'cert="{domain}"']
    if favicon_hash is not None:
        queries.append(f'icon_hash="{favicon_hash}"')
    async with httpx.AsyncClient(timeout=TIMEOUT) as c:
        for q in queries:
            r = await c.get("https://fofa.info/api/v1/search/all",
                            params={"email": email, "key": key,
                                    "qbase64": base64.b64encode(q.encode()).decode(),
                                    "size": "50", "fields": "ip,host"})
            if r.status_code != 200:
                continue
            for row in r.json().get("results") or []:
                if row and row[0]:
                    ips.add(row[0])
    return {"hosts": [], "ips": sorted(ips), "records": len(ips)}


_RUNNERS = {
    "rapiddns": lambda d, f: _rapiddns(d),
    "hackertarget": lambda d, f: _hackertarget(d),
    "securitytrails": lambda d, f: _securitytrails(d),
    "virustotal": lambda d, f: _virustotal(d),
    "censys": lambda d, f: _censys(d),
    "zoomeye": _zoomeye,
    "fofa": _fofa,
}


async def collect(domain: str, favicon_hash: int | None = None) -> dict:
    """Run every enabled source concurrently. Returns
    {"hosts": [...], "ips": [...], "by_source": {name: {...}}, "notes": [...],
     "enabled": [...]}."""
    names = enabled_sources()
    notes: list[str] = []
    by_source: dict[str, dict] = {}

    async def one(name: str):
        try:
            res = await _RUNNERS[name](domain, favicon_hash)
            by_source[name] = res
        except Exception as e:
            notes.append(f"{name}: {type(e).__name__}")
            by_source[name] = {"hosts": [], "ips": [], "records": 0}

    async with asyncio.TaskGroup() as tg:
        for n in names:
            tg.create_task(one(n))

    hosts = sorted({h for r in by_source.values() for h in r["hosts"]})
    ips = sorted({i for r in by_source.values() for i in r["ips"]})
    return {"hosts": hosts, "ips": ips, "by_source": by_source,
            "notes": notes, "enabled": names}
