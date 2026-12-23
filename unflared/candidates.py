"""Candidate hostname discovery: certificate transparency logs (crt.sh),
a curated list of high-risk subdomain patterns, and MX/TXT-derived names.
"""
from __future__ import annotations

import asyncio
import os

import httpx

CRTSH_TIMEOUT = 25.0

# Hostnames that most often bypass the proxy because they're used for
# direct management, delivery or legacy access.
WORDLIST = [
    "direct", "direct-connect", "origin", "orig", "src", "ftp", "sftp", "ftps",
    "cpanel", "webdisk", "webmail", "whm", "mail", "mx", "mx1", "mx2", "smtp",
    "smtp2", "imap", "pop", "pop3", "relay", "mta", "owa", "exchange",
    "dev", "development", "staging", "stage", "uat", "qa", "test", "testing",
    "demo", "sandbox", "beta", "alpha", "preprod", "pre", "old", "new", "legacy",
    "admin", "portal", "intranet", "internal", "corp", "dmz", "lab", "core",
    "api", "apis", "app", "apps", "mobile", "m", "web", "www2", "www3", "web1",
    "web2", "server", "srv", "srv1", "srv2", "host", "vps", "cloud", "node",
    "prod", "production", "dr", "failover", "backup", "bak", "db", "database",
    "sql", "mysql", "pgsql", "postgres", "pg", "redis", "mongo", "cache",
    "jenkins", "ci", "cd", "build", "git", "gitlab", "svn", "hg", "jira",
    "confluence", "wiki", "docs", "dashboard", "panel", "control", "manager",
    "monitor", "monitoring", "grafana", "kibana", "elastic", "status",
    "gateway", "gw", "edge", "proxy", "prx", "lb", "loadbalancer", "nat",
    "vpn", "remote", "rdp", "terminal", "ts", "citrix", "vdi", "vm", "vcenter",
    "ns1", "ns2", "dns", "ns", "whois", "cdn", "static", "assets", "media",
    "img", "images", "files", "dl", "download", "downloads", "upload",
    "uploads", "shop", "store", "pay", "billing", "sso", "auth", "login",
    "id", "account", "crm", "erp", "sap", "sas", "sharepoint", "sp", "archive",
    "data", "nfs", "s3", "bucket", "storage", "backup2", "snapshot",
]

SEEDS = ["www", ""]


def parse_batch_text(text: str) -> list[str]:
    """One domain per line; lines starting with # are comments, duplicates
    and junk are filtered."""
    out, seen = [], set()
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        d = normalize_domain(line)
        if not d or d in seen:
            continue
        seen.add(d)
        out.append(d)
    return out


def normalize_domain(raw: str) -> str | None:
    d = (raw or "").strip().lower()
    d = d.split("/")[0].split("?")[0].split("#")[0]
    if d.startswith("www."):
        d = d[4:]
    if not d or "." not in d or " " in d:
        return None
    if d.endswith("."):
        d = d[:-1]
    if not d.replace("-", "").replace(".", "").isalnum():
        return None
    return d


async def crtsh_subdomains(domain: str) -> list[str]:
    """Query crt.sh for every name that ever appeared on a certificate for
    this domain (including wildcards and historical issuances)."""
    url = "https://crt.sh/"
    params = {"q": f"%.{domain}", "output": "json"}
    names: set[str] = set()
    for attempt in (1, 2):
        try:
            async with httpx.AsyncClient(timeout=CRTSH_TIMEOUT, follow_redirects=True) as c:
                r = await c.get(url, params=params)
            if r.status_code == 200:
                rows = r.json()
                if isinstance(rows, list):
                    for row in rows:
                        for raw in (row.get("name_value") or "").split("\n"):
                            n = raw.strip().lower().lstrip("*.").rstrip(".")
                            if n and n.endswith(domain) and n != domain:
                                names.add(n)
                break
            # crt.sh throttles with 503; back off and retry once
            if r.status_code in (502, 503) and attempt == 1:
                await asyncio.sleep(4)
        except Exception:
            if attempt == 1:
                await asyncio.sleep(4)
    return sorted(names)


def wordlist_subdomains(domain: str) -> list[str]:
    return [f"{w}.{domain}" for w in WORDLIST]


# ---------------------------------------------------------------------------
# Origin-revealing subdomains: labels whose very purpose is to bypass the
# proxy, plus the numeric/zero-padded variants admins actually deploy
# (origin1, origin2, web01, srv-2, ...).
# ---------------------------------------------------------------------------

ORIGIN_WORDS = [
    "origin", "origin-server", "origin1", "origin2", "orig", "src", "source",
    "direct", "direct-connect", "direct1", "direct2", "real", "real-server",
    "backend", "back-end", "upstream", "unproxied", "no-proxy", "noproxy",
    "no-cf", "nocf", "cf-bypass", "bypass", "bare", "raw", " naked",
    "server", "server1", "server2", "srv", "srv1", "srv2", "web", "web1",
    "web2", "web01", "web02", "node", "node1", "node2", "host", "host1",
    "vps", "vps1", "dedicated", "dedi", "colo", "dc", "datacenter",
    "lb", "lb1", "loadbalancer", "haproxy", "nginx", "apache", "traefik",
    "caddy", "envoy", "varnish", "gateway", "gw", "edge", "proxy", "prx",
    "reverse-proxy", "rproxy", "nat", "fw", "firewall", "router",
    "admin", "administrator", "manage", "management", "console", "control",
    "panel", "cpanel", "whm", "plesk", "webmin", "phpmyadmin", "pma",
    "adminer", "pgadmin", "portainer", "rancher", "cockpit",
    "ssh", "rdp", "terminal", "ts", "citrix", "vdi", "vm", "esxi",
    "vcenter", "hyperv", "proxmox", "ilo", "ipmi", "idrac", "drac", "kvm",
    "ipmi", "bmc", "vpn", "sslvpn", "remote", "ras", "dialin", "meet",
    "ftp", "sftp", "ftps", "files", "nas", "san", "nfs", "smb",
    "db", "database", "sql", "mysql", "mariadb", "pgsql", "postgres",
    "mssql", "oracle", "mongo", "redis", "memcached", "elastic",
    "staging", "stage", "uat", "qa", "test", "testing", "dev", "development",
    "preprod", "pre", "demo", "sandbox", "beta", "alpha", "old", "new",
    "legacy", "archive", "backup", "bak", "dr", "failover", "standby",
    "internal", "intranet", "corp", "dmz", "lab", "core", "prod",
    "production", "private", "hidden", "secret", "temp", "tmp",
]
ORIGIN_WORDS = [w.strip() for w in ORIGIN_WORDS if w.strip()]

# numeric variants for the labels most often deployed in fleets
_NUMERIC_BASES = ["origin", "direct", "backend", "web", "srv", "server",
                  "node", "app", "api", "mail", "mx", "db", "vps", "lb"]


def origin_subdomains(domain: str) -> list[str]:
    out = {f"{w}.{domain}" for w in ORIGIN_WORDS}
    for base in _NUMERIC_BASES:
        for n in range(1, 4):
            out.add(f"{base}{n}.{domain}")
            out.add(f"{base}{n:02d}.{domain}")
            out.add(f"{base}-{n}.{domain}")
    return sorted(out)


async def discover(domain: str, mx: list[str], spf: dict,
                   passive: dict | None = None) -> dict:
    """Build the full candidate set. Returns hostnames grouped by source."""
    ct = await crtsh_subdomains(domain)
    names: dict[str, set[str]] = {
        "ct": set(), "wordlist": set(), "origin": set(),
        "mail": set(), "seed": set(), "passive": set(),
    }

    names["ct"].update(ct)
    names["wordlist"].update(wordlist_subdomains(domain))
    names["origin"].update(origin_subdomains(domain))
    for h in [*(mx or []), *(spf.get("hosts") or [])]:
        h = h.lower().rstrip(".")
        if h.endswith(domain) and h != domain:
            names["mail"].add(h)
        elif "." in h:
            # external mail infrastructure: also a candidate in its own right
            names["mail"].add(h)
    names["seed"].update({f"{s}.{domain}" if s else domain for s in SEEDS})
    if passive:
        names["passive"].update(passive.get("hosts") or [])
    return names
