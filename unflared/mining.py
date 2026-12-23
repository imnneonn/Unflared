"""Asset & link mining (v2.5): hostnames and bare IPs hidden in the site's
own HTML, JS bundles, robots.txt, sitemaps and policy files.

Wordlists guess; the site itself *tells* you about staging hosts, CDN
origins and forgotten admin panels. Everything found here is a candidate
like any other - it still has to resolve and verify.
"""
from __future__ import annotations

import asyncio
import re

import httpx

TIMEOUT = 8.0
MAX_JS = 6
MAX_HOSTS = 200

_URL_RE = re.compile(r"(?:https?:)?//([a-z0-9][a-z0-9.-]+\.[a-z]{2,})", re.I)
_BARE_HOST_RE = re.compile(r"[\"'`(]([a-z0-9][a-z0-9-]*(?:\.[a-z0-9-]+)*\.{d})[\"'`/):]", re.I)
_IP_RE = re.compile(r"(?<![0-9.])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?![0-9.])")
_LOC_RE = re.compile(r"<loc>\s*([^<\s]+)\s*</loc>", re.I)
_SCRIPT_RE = re.compile(r"<script[^>]+src=[\"']([^\"']+)[\"']", re.I)


def _extract(text: str, domain: str) -> tuple[set[str], set[str]]:
    hosts, ips = set(), set()
    for m in _URL_RE.finditer(text or ""):
        h = m.group(1).lower().rstrip(".")
        if h.endswith("." + domain) or h == domain:
            hosts.add(h)
    bare = re.compile(_BARE_HOST_RE.pattern.replace("{d}", re.escape(domain)), re.I)
    for m in bare.finditer(text or ""):
        hosts.add(m.group(1).lower())
    for m in _IP_RE.finditer(text or ""):
        ip = m.group(0)
        parts = ip.split(".")
        if all(0 <= int(p) <= 255 for p in parts) and not ip.startswith(("0.", "127.")):
            ips.add(ip)
    return hosts, ips


async def _get(url: str) -> str:
    try:
        async with httpx.AsyncClient(timeout=TIMEOUT, follow_redirects=True) as c:
            r = await c.get(url)
        if r.status_code == 200:
            return r.text or ""
    except Exception:
        pass
    return ""


async def mine(domain: str) -> dict:
    """Returns {"hosts": [...], "ips": [...], "files": [urls checked]}."""
    base = f"https://{domain}"
    urls = [f"{base}/", f"{base}/robots.txt", f"{base}/sitemap.xml",
            f"{base}/.well-known/security.txt", f"{base}/crossdomain.xml",
            f"{base}/clientaccesspolicy.xml"]
    bodies = await asyncio.gather(*(_get(u) for u in urls))
    hosts: set[str] = set()
    ips: set[str] = set()
    checked = []
    for u, body in zip(urls, bodies):
        if not body:
            continue
        checked.append(u)
        h, i = _extract(body, domain)
        hosts |= h
        ips |= i
        if u.endswith("sitemap.xml"):
            # one level of sitemap-index nesting
            locs = _LOC_RE.findall(body)[:10]
            nested = await asyncio.gather(*(_get(l) for l in locs
                                            if l.lower().startswith("http")))
            for nb in nested:
                h2, i2 = _extract(nb, domain)
                hosts |= h2
                ips |= i2
                for l in _LOC_RE.findall(nb)[:50]:
                    h3, i3 = _extract(l, domain)
                    hosts |= h3
                    ips |= i3

    # same-origin JS bundles
    home = bodies[0] or ""
    scripts = []
    for m in _SCRIPT_RE.finditer(home):
        src = m.group(1)
        if src.startswith("//"):
            src = "https:" + src
        elif src.startswith("/"):
            src = base + src
        elif not src.startswith("http"):
            src = base + "/" + src
        if src.lower().startswith(base.lower()) and src not in scripts:
            scripts.append(src)
    for s in scripts[:MAX_JS]:
        body = await _get(s)
        if body:
            checked.append(s)
            h, i = _extract(body, domain)
            hosts |= h
            ips |= i

    hosts.discard(domain)
    return {"hosts": sorted(hosts)[:MAX_HOSTS], "ips": sorted(ips),
            "files": checked}
