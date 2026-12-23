"""Hosting provider and geolocation lookup for an IP.

Primary: ipwho.is (free, no key, HTTPS, returns ASN/org/geo).
Fallback: RDAP (rdap.org) for the responsible organization when ipwho.is
is unavailable. Results are cached on disk.
"""
from __future__ import annotations

import json
import os
import time
from pathlib import Path

import httpx

TIMEOUT = 10.0
_mem_cache: dict[str, dict] = {}


def _data_dir(data_dir: Path | None) -> Path:
    return Path(data_dir or os.environ.get("UNFLARED_DATA", "~/.local/share/unflared-v2")).expanduser()


def _disk_cache(data_dir: Path, ip: str) -> tuple[Path, float]:
    return data_dir / "ipcache" / f"{ip.replace(':', '_')}.json", 7 * 86400


def _normalize_ipwho(d: dict) -> dict:
    conn = d.get("connection") or {}
    return {
        "ip": d.get("ip"),
        "org": (conn.get("org") or conn.get("isp") or conn.get("domain") or "").strip() or None,
        "asn": f"AS{conn.get('asn')}" if conn.get("asn") else None,
        "country": d.get("country") or None,
        "country_code": d.get("country_code") or None,
        "city": d.get("city") or None,
        "lat": d.get("latitude"),
        "lon": d.get("longitude"),
        "source": "ipwho.is",
    }


def _normalize_rdap(d: dict) -> dict:
    org, cc = None, None
    try:
        for ent in d.get("entities", []):
            if "registrant" in (ent.get("roles") or []) or not org:
                v = (ent.get("vcardArray") or [None, []])[1]
                for item in v or []:
                    if item and item[0] == "fn":
                        org = org or item[3]
        remarks = d.get("remarks") or []
        for r in remarks:
            if (r.get("title") or "").lower() in ("description", "remarks"):
                org = org or (r.get("description") or [None])[0]
        cc = (d.get("country") or "").lower() or None
    except Exception:
        pass
    return {
        "ip": d.get("handle"),
        "org": org,
        "asn": None,
        "country": None,
        "country_code": cc,
        "city": None,
        "lat": None,
        "lon": None,
        "source": "rdap",
    }


async def lookup(ip: str, data_dir: Path | None = None) -> dict:
    """Return {org, asn, country, country_code, city, lat, lon, source}."""
    if ip in _mem_cache:
        return _mem_cache[ip]
    dd = _data_dir(data_dir)
    cpath, ttl = _disk_cache(dd, ip)
    if cpath.exists():
        try:
            blob = json.loads(cpath.read_text())
            if time.time() - blob.get("_ts", 0) < ttl:
                _mem_cache[ip] = blob
                return blob
        except Exception:
            pass

    info: dict = {}
    try:
        async with httpx.AsyncClient(timeout=TIMEOUT) as c:
            r = await c.get(f"https://ipwho.is/{ip}")
            if r.status_code == 200:
                d = r.json()
                if d.get("success") is not False:
                    info = _normalize_ipwho(d)
    except Exception:
        info = {}

    if not info.get("org"):
        try:
            async with httpx.AsyncClient(timeout=TIMEOUT, follow_redirects=True) as c:
                r = await c.get(f"https://rdap.org/ip/{ip}")
                if r.status_code == 200:
                    rd = _normalize_rdap(r.json())
                    info = {**rd, **{k: v for k, v in info.items() if v not in (None, "")}}
        except Exception:
            pass

    info.setdefault("ip", ip)
    info = {k: v for k, v in info.items() if k in
            ("ip", "org", "asn", "country", "country_code", "city", "lat", "lon", "source")}
    try:
        cpath.parent.mkdir(parents=True, exist_ok=True)
        info["_ts"] = time.time()
        cpath.write_text(json.dumps(info))
    except Exception:
        pass
    _mem_cache[ip] = info
    return info
