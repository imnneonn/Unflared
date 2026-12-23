"""CDN / WAF fingerprinting.

An IP outside Cloudflare's ranges is not automatically an exposed origin -
it might sit behind Akamai, Fastly, CloudFront, Sucuri, Imperva, etc.
Misclassifying those as leaks produces false positives, so every candidate
is checked three ways:

  1. CNAME chain patterns  (*.cloudfront.net, *.edgekey.net, ...)
  2. Published IP ranges   (CloudFront, Fastly, Google - fetched + cached)
  3. Response headers      (x-amz-cf-id, x-sucuri-id, x-iinfo, ...)

Anything classified as another CDN/WAF is reported as "proxied" (informational,
zero exposure weight) instead of "exposed".
"""
from __future__ import annotations

import ipaddress
import json
import re
import time
from pathlib import Path

import httpx

CACHE_TTL = 24 * 3600

# CNAME suffix -> provider
CNAME_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("Cloudflare", re.compile(r"\.(cloudflare\.net|cdn\.cloudflare\.net)$", re.I)),
    ("AWS CloudFront", re.compile(r"\.cloudfront\.net$", re.I)),
    ("Akamai", re.compile(r"\.(akamaiedge\.net|edgekey\.net|edgesuite\.net|akamai\.net|akamaized\.net)$", re.I)),
    ("Fastly", re.compile(r"\.(fastly\.net|fastlylb\.net)$", re.I)),
    ("Azure CDN / Front Door", re.compile(r"\.(azureedge\.net|trafficmanager\.net|azurefd\.net|cloudapp\.net)$", re.I)),
    ("Google Cloud CDN", re.compile(r"\.(googleusercontent\.com|appspot\.com|withgoogle\.com)$", re.I)),
    ("Sucuri WAF", re.compile(r"\.sucuri\.net$", re.I)),
    ("Imperva / Incapsula", re.compile(r"\.(incapdns\.net|impervadns\.net)$", re.I)),
    ("StackPath", re.compile(r"\.(stackpathdns\.com|hwcdn\.net|stackpathcdn\.com)$", re.I)),
    ("CDN77", re.compile(r"\.cdn77\.(org|net|com)$", re.I)),
    ("BunnyCDN", re.compile(r"\.b-cdn\.net$", re.I)),
    ("KeyCDN", re.compile(r"\.kxcdn\.com$", re.I)),
    ("AWS ELB/ALB", re.compile(r"\.elb\.amazonaws\.com$", re.I)),
    ("AWS Global Accelerator", re.compile(r"\.awsglobalaccelerator\.com$", re.I)),
]

# header name (lowercase) -> provider. Checked on responses from candidate IPs.
HEADER_SIGNATURES: list[tuple[str, str]] = [
    ("cf-ray", "Cloudflare"),
    ("cf-cache-status", "Cloudflare"),
    ("x-amz-cf-id", "AWS CloudFront"),
    ("x-amz-cf-pop", "AWS CloudFront"),
    ("x-fastly-request-id", "Fastly"),
    ("x-served-by", "Fastly"),
    ("x-akamai-transformed", "Akamai"),
    ("akamai-grn", "Akamai"),
    ("x-akamai-request-id", "Akamai"),
    ("x-azure-ref", "Azure CDN / Front Door"),
    ("x-sucuri-id", "Sucuri WAF"),
    ("x-sucuri-cache", "Sucuri WAF"),
    ("x-iinfo", "Imperva / Incapsula"),
    ("x-cdn", "Imperva / Incapsula"),
    ("x-hw", "StackPath"),
    ("x-bunny-cache", "BunnyCDN"),
    ("x-edgepop", "CDN77"),
]

# server header substrings -> provider
SERVER_SIGNATURES: list[tuple[str, str]] = [
    ("cloudfront", "AWS CloudFront"),
    ("akamaighost", "Akamai"),
    ("akamai", "Akamai"),
    ("sucuri", "Sucuri WAF"),
    ("bunnycdn", "BunnyCDN"),
    ("stackpath", "StackPath"),
    ("varnish", "Varnish cache"),
    ("ats/", "Apache Traffic Server"),
]

_RANGE_SOURCES = {
    "AWS CloudFront": ("https://ip-ranges.amazonaws.com/ip-ranges.json", "cloudfront"),
    "Fastly": ("https://api.fastly.com/public-ip-list", "fastly"),
    "Google Cloud": ("https://www.gstatic.com/ipranges/goog.json", "google"),
}

_ranges: dict[str, list] | None = None
_ranges_at: float = 0.0


def classify_chain(chain: list[str]) -> str | None:
    for name in chain[1:] if len(chain) > 1 else []:
        for provider, pat in CNAME_PATTERNS:
            if pat.search(name):
                return provider
    return None


def classify_headers(headers) -> str | None:
    get = headers.get
    for h, provider in HEADER_SIGNATURES:
        if get(h):
            return provider
    server = (get("server") or "").lower()
    for frag, provider in SERVER_SIGNATURES:
        if frag in server:
            return provider
    return None


def _load_ranges(data_dir: Path | None) -> dict[str, list]:
    global _ranges, _ranges_at
    if _ranges is not None and time.time() - _ranges_at < 600:
        return _ranges
    dd = Path(data_dir or "~/.local/share/unflared-v2").expanduser()
    cpath = dd / "cdn_ranges.json"
    if cpath.exists():
        try:
            blob = json.loads(cpath.read_text())
            if time.time() - blob.get("fetched_at", 0) < CACHE_TTL:
                _ranges = {k: [ipaddress.ip_network(n, strict=False) for n in v]
                           for k, v in blob["ranges"].items()}
                _ranges_at = time.time()
                return _ranges
        except Exception:
            pass

    out: dict[str, list] = {}
    for provider, (url, kind) in _RANGE_SOURCES.items():
        try:
            r = httpx.get(url, timeout=12, follow_redirects=True)
            if r.status_code != 200:
                continue
            d = r.json()
            nets = []
            if kind == "cloudfront":
                nets = [p["ip_prefix"] for p in d.get("prefixes", [])
                        if p.get("service") == "CLOUDFRONT"]
                nets += [p["ipv6_prefix"] for p in d.get("ipv6_prefixes", [])
                         if p.get("service") == "CLOUDFRONT"]
            elif kind == "fastly":
                nets = d.get("addresses", []) + d.get("ipv6_addresses", [])
            elif kind == "google":
                nets = [p.get("ipv4Prefix") or p.get("ipv6Prefix")
                        for p in d.get("prefixes", [])]
                nets = [n for n in nets if n]
            out[provider] = [ipaddress.ip_network(n, strict=False) for n in nets]
        except Exception:
            continue
    _ranges, _ranges_at = out, time.time()
    try:
        dd.mkdir(parents=True, exist_ok=True)
        cpath.write_text(json.dumps({
            "fetched_at": time.time(),
            "ranges": {k: [str(n) for n in v] for k, v in out.items()},
        }))
    except Exception:
        pass
    return out


def classify_ip(ip: str, data_dir: Path | None = None) -> str | None:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return None
    for provider, nets in _load_ranges(data_dir).items():
        if any(addr in n for n in nets):
            return provider
    return None
