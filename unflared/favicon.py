"""Favicon pivoting.

The favicon is an application fingerprint: the same app (same origin server,
same admin panel, same framework default) serves the same icon bytes. We
hash it exactly the way Shodan does - mmh3 of the base64-with-newlines
encoding - so the hash can be used both for Shodan's http.favicon.hash
search and for direct comparison against candidate IPs, no API key needed
for the latter.
"""
from __future__ import annotations

import base64
import re

import httpx

TIMEOUT = 8.0
FAVICON_PATHS = ["/favicon.ico", "/favicon.png", "/apple-touch-icon.png",
                 "/apple-touch-icon-precomposed.png"]

_LINK_ICON_RE = re.compile(
    r"<link[^>]+rel=[\"'][^\"']*(?:icon|shortcut)[^\"']*[\"'][^>]*>", re.I)
_HREF_RE = re.compile(r"href=[\"']([^\"']+)[\"']", re.I)


# ---------------------------------------------------------------------------
# MurmurHash3 x86_32 (Shodan's favicon hash). Pure-python fallback so the
# tool works even where the mmh3 wheel is unavailable; the C package is used
# when present.
# ---------------------------------------------------------------------------

def _mmh3_32(data: bytes, seed: int = 0) -> int:
    c1, c2 = 0xcc9e2d51, 0x1b873593
    length = len(data)
    h1 = seed
    rounded_end = length & 0xfffffffc
    for i in range(0, rounded_end, 4):
        k1 = (data[i] | (data[i + 1] << 8) | (data[i + 2] << 16)
              | (data[i + 3] << 24)) & 0xffffffff
        k1 = (k1 * c1) & 0xffffffff
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xffffffff
        k1 = (k1 * c2) & 0xffffffff
        h1 ^= k1
        h1 = ((h1 << 13) | (h1 >> 19)) & 0xffffffff
        h1 = (h1 * 5 + 0xe6546b64) & 0xffffffff
    k1 = 0
    tail = data[rounded_end:]
    if len(tail) >= 3:
        k1 ^= tail[2] << 16
    if len(tail) >= 2:
        k1 ^= tail[1] << 8
    if len(tail) >= 1:
        k1 ^= tail[0]
        k1 = (k1 * c1) & 0xffffffff
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xffffffff
        k1 = (k1 * c2) & 0xffffffff
        h1 ^= k1
    h1 ^= length
    h1 ^= h1 >> 16
    h1 = (h1 * 0x85ebca6b) & 0xffffffff
    h1 ^= h1 >> 13
    h1 = (h1 * 0xc2b2ae35) & 0xffffffff
    h1 ^= h1 >> 16
    return h1 - 0x100000000 if h1 >= 0x80000000 else h1


try:
    import mmh3 as _mmh3

    def _hash(data: bytes) -> int:
        return _mmh3.hash(data)
except Exception:
    def _hash(data: bytes) -> int:
        return _mmh3_32(data)


def shodan_hash(favicon_bytes: bytes) -> int:
    """Shodan's http.favicon.hash value for these icon bytes."""
    return _hash(base64.encodebytes(favicon_bytes))


# ---------------------------------------------------------------------------
# Fetching
# ---------------------------------------------------------------------------

async def fetch_favicon(base_url: str, headers: dict | None = None,
                        verify_tls: bool = True) -> bytes | None:
    """Try the standard icon paths, then any <link rel=icon> in the page."""
    base_url = base_url.rstrip("/")
    async with httpx.AsyncClient(timeout=TIMEOUT, follow_redirects=True,
                                 verify=verify_tls, headers=headers or {}) as c:
        for path in FAVICON_PATHS:
            try:
                r = await c.get(base_url + path)
                ct = (r.headers.get("content-type") or "").lower()
                if r.status_code == 200 and r.content and (
                        "image" in ct or "icon" in ct or path.endswith(".ico")):
                    return r.content
            except Exception:
                continue
        # fall back to whatever the HTML declares
        try:
            r = await c.get(base_url + "/")
            if r.status_code == 200:
                for tag in _LINK_ICON_RE.findall(r.text):
                    m = _HREF_RE.search(tag)
                    if not m:
                        continue
                    href = m.group(1)
                    if href.startswith("data:"):
                        continue
                    url = href if href.startswith("http") else base_url + "/" + href.lstrip("/")
                    try:
                        ir = await c.get(url)
                        if ir.status_code == 200 and ir.content:
                            return ir.content
                    except Exception:
                        continue
        except Exception:
            pass
    return None
