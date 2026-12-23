"""Cloudflare IP range matching.

Fetches Cloudflare's published IPv4/IPv6 ranges, caches them on disk for 24h,
and falls back to a bundled snapshot if the fetch fails or is offline.
"""
from __future__ import annotations

import ipaddress
import json
import os
import time
from pathlib import Path

CF_IPS_V4_URL = "https://www.cloudflare.com/ips-v4"
CF_IPS_V6_URL = "https://www.cloudflare.com/ips-v6"
CACHE_TTL = 24 * 3600

# Bundled snapshot (Cloudflare published ranges, 2026). Used when the live
# fetch is unavailable so the scanner never silently treats CF IPs as origin.
FALLBACK_V4 = [
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
    "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
    "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
    "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
]
FALLBACK_V6 = [
    "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32",
    "2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32",
]

_cache: list[ipaddress.IPv4Network | ipaddress.IPv6Network] | None = None
_cache_loaded_at: float = 0.0


def _cache_path(data_dir: Path) -> Path:
    return data_dir / "cloudflare_ranges.json"


def _parse_ranges(text_v4: str, text_v6: str):
    nets = []
    for line in (text_v4 + "\n" + text_v6).splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            nets.append(ipaddress.ip_network(line, strict=False))
        except ValueError:
            continue
    return nets


def load_ranges(data_dir: Path | None = None, force: bool = False):
    """Return (networks, source). source is 'live', 'cache' or 'fallback'."""
    global _cache, _cache_loaded_at
    if _cache is not None and not force and (time.time() - _cache_loaded_at) < 600:
        return _cache, "memory"

    data_dir = Path(data_dir or os.environ.get("UNFLARED_DATA", "~/.local/share/unflared-v2")).expanduser()
    cpath = _cache_path(data_dir)

    if not force and cpath.exists():
        try:
            blob = json.loads(cpath.read_text())
            if time.time() - blob.get("fetched_at", 0) < CACHE_TTL:
                nets = [ipaddress.ip_network(n, strict=False) for n in blob["ranges"]]
                _cache, _cache_loaded_at = nets, time.time()
                return nets, "cache"
        except Exception:
            pass

    nets, source = None, "fallback"
    try:
        import httpx
        r4 = httpx.get(CF_IPS_V4_URL, timeout=10, follow_redirects=True)
        r6 = httpx.get(CF_IPS_V6_URL, timeout=10, follow_redirects=True)
        if r4.status_code == 200 and r6.status_code == 200:
            nets = _parse_ranges(r4.text, r6.text)
            source = "live"
    except Exception:
        nets = None

    if not nets:
        nets = _parse_ranges("\n".join(FALLBACK_V4), "\n".join(FALLBACK_V6))

    try:
        data_dir.mkdir(parents=True, exist_ok=True)
        cpath.write_text(json.dumps({
            "fetched_at": time.time(),
            "source": source,
            "ranges": [str(n) for n in nets],
        }))
    except Exception:
        pass

    _cache, _cache_loaded_at = nets, time.time()
    return nets, source


def is_cloudflare(ip: str, data_dir: Path | None = None) -> bool:
    """True if the IP falls inside Cloudflare's published ranges."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    nets, _ = load_ranges(data_dir)
    return any(addr in net for net in nets)


def cloudflare_source(data_dir: Path | None = None) -> str:
    _, source = load_ranges(data_dir)
    return source
