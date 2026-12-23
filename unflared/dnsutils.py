"""DNS helpers: candidate resolution, CNAME chain walking, wildcard detection,
and SPF/MX record mining.
"""
from __future__ import annotations

import asyncio
import random
import re
import string
from dataclasses import dataclass, field

import dns.asyncresolver
import dns.exception
import dns.resolver

RESOLVE_TIMEOUT = 5.0
MAX_CHAIN = 10


@dataclass
class Resolution:
    host: str
    ips: list[str] = field(default_factory=list)
    ips6: list[str] = field(default_factory=list)
    chain: list[str] = field(default_factory=list)   # CNAME path, host first
    error: str | None = None

    @property
    def resolved(self) -> bool:
        return bool(self.ips or self.ips6)

    @property
    def all_ips(self) -> list[str]:
        return self.ips + self.ips6

    @property
    def final_name(self) -> str:
        return self.chain[-1] if self.chain else self.host


class _TimeoutResolver(dns.resolver.Resolver):
    pass


def _resolver() -> dns.asyncresolver.Resolver:
    r = dns.asyncresolver.Resolver()
    r.lifetime = RESOLVE_TIMEOUT
    r.timeout = RESOLVE_TIMEOUT
    r.search = []           # never append local search domains
    r.ndots = 0
    return r


RESOLVER = _resolver()


async def resolve_a(name: str) -> Resolution:
    """Resolve A records for name, following the CNAME chain manually so the
    full path is preserved (e.g. dev.example.com -> origin.example.com -> IP)."""
    res = Resolution(host=name)
    current = name
    res.chain.append(current)
    seen = {current}
    try:
        for _ in range(MAX_CHAIN):
            # Does a CNAME exist at this node?
            try:
                cname = await RESOLVER.resolve(current, "CNAME")
                target = str(cname[0]).rstrip(".")
            except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers, dns.exception.Timeout):
                target = None
            except Exception as e:
                res.error = _err_str(e)
                return res

            if target:
                if target in seen:               # CNAME loop, stop
                    break
                seen.add(target)
                res.chain.append(target)
                current = target
                continue
            break

        ans = await RESOLVER.resolve(current, "A")
        res.ips = sorted({r.address for r in ans})
    except dns.resolver.NXDOMAIN:
        res.error = "NXDOMAIN"
    except (dns.resolver.LifetimeTimeout, dns.exception.Timeout):
        res.error = "timeout"
    except dns.resolver.NoAnswer:
        res.error = "no A record"                 # e.g. AAAA-only or MX-only host
    except dns.resolver.NoNameservers:
        res.error = "no nameservers"
    except Exception as e:
        res.error = _err_str(e)

    # AAAA too: an IPv6-only origin is invisible to A-only scanning
    if res.error in (None, "no A record"):
        try:
            ans6 = await RESOLVER.resolve(current, "AAAA")
            res.ips6 = sorted({r.address for r in ans6})
            if res.ips6:
                res.error = None
        except Exception:
            pass
        if not res.ips and not res.ips6 and res.error is None:
            res.error = "no A/AAAA record"
    return res


def _err_str(e: Exception) -> str:
    return type(e).__name__


_random_pool = string.ascii_lowercase + string.digits


async def wildcard_check(domain: str) -> dict:
    """Detect wildcard DNS: probe nonexistent labels and see whether they
    resolve. Returns {"wildcard": bool, "ips": [...], "probe": "..."}.

    Two probes are used (a plain random label and a nested one) because some
    setups only wildcard one level deep.
    """
    probes = {}
    l1 = "o" + "".join(random.choices(_random_pool, k=16)) + "-nx." + domain
    l2 = "".join(random.choices(_random_pool, k=10)) + ".o" + \
        "".join(random.choices(_random_pool, k=10)) + "-nx." + domain
    for probe in (l1, l2):
        r = await resolve_a(probe)
        probes[probe] = r.ips
    wildcard_ips = sorted({ip for ips in probes.values() for ip in ips})
    return {"wildcard": bool(wildcard_ips), "ips": wildcard_ips,
            "probes": probes, "probe": l1}


# ---------------------------------------------------------------------------
# SPF / TXT mining
# ---------------------------------------------------------------------------

_IP4_RE = re.compile(r"ip4:([0-9a-fA-F:.+/]+)")
_IP6_RE = re.compile(r"ip6:([0-9a-fA-F:.+/]+)")
_INCLUDE_RE = re.compile(r"include:([a-z0-9._-]+)", re.I)
_A_RE = re.compile(r"(?<![a-z0-9])a(?::([a-z0-9._-]+))?(?=[\s/]|$)", re.I)


async def spf_mine(domain: str, max_depth: int = 3, max_hosts: int = 24) -> dict:
    """Extract IPs authorized by SPF records (ip4/ip6 mechanisms, a/mx
    mechanisms and include: hops). Returns candidate IPs plus the hostnames
    that referenced them, so mail infra sharing the web origin shows up."""
    ips: list[str] = []
    hosts: list[str] = []
    records: list[str] = []
    visited: set[str] = set()

    async def walk(name: str, depth: int):
        if depth > max_depth or name in visited or len(hosts) > max_hosts:
            return
        visited.add(name)
        try:
            txts = await RESOLVER.resolve(name, "TXT")
        except Exception:
            return
        for txt in txts:
            text = b"".join(t for t in txt.strings).decode("utf-8", "replace")
            if not text.lower().startswith("v=spf1"):
                continue
            records.append(f"{name}: {text}")
            for m in _IP4_RE.finditer(text):
                ips.append(m.group(1))
            for m in _IP6_RE.finditer(text):
                ips.append(m.group(1))
            for m in _INCLUDE_RE.finditer(text):
                hosts.append(m.group(1))
                await walk(m.group(1).lower(), depth + 1)
            for m in _A_RE.finditer(text):
                ahost = (m.group(1) or name).lower()
                hosts.append(ahost)
                r = await resolve_a(ahost)
                ips.extend(r.ips)
            if re.search(r"(?<![a-z0-9])mx(?=[\s/]|$)", text, re.I):
                try:
                    mxs = await RESOLVER.resolve(name, "MX")
                    for mx in mxs:
                        mhost = str(mx.exchange).rstrip(".").lower()
                        if mhost and mhost != ".":
                            hosts.append(mhost)
                            r = await resolve_a(mhost)
                            ips.extend(r.ips)
                except Exception:
                    pass

    await walk(domain, 0)

    def valid(ip: str) -> bool:
        return "/" in ip or re.match(r"^[0-9a-fA-F:.]+$", ip or "") is not None

    return {
        "ips": sorted(set(i for i in ips if valid(i))),
        "hosts": sorted(set(h for h in hosts if h)),
        "records": records,
    }


async def mx_hosts(domain: str) -> list[str]:
    try:
        mxs = await RESOLVER.resolve(domain, "MX")
        return sorted({str(m.exchange).rstrip(".").lower() for m in mxs
                       if str(m.exchange).rstrip(".") not in ("", ".")})
    except Exception:
        return []


# ---------------------------------------------------------------------------
# Zone transfer + reverse DNS (v2.5)
# ---------------------------------------------------------------------------

async def axfr(domain: str, max_ns: int = 3) -> dict:
    """Attempt a zone transfer against the domain's nameservers. A
    misconfigured NS dumps the whole zone - every internal hostname at once.
    Almost always refused; that refusal is the expected, healthy answer."""
    import dns.query
    import dns.rdatatype
    try:
        nss = await RESOLVER.resolve(domain, "NS")
        ns_names = [str(n.target).rstrip(".") for n in nss][:max_ns]
    except Exception as e:
        return {"hosts": [], "ns": [], "error": f"axfr: {_err_str(e)}"}
    hosts: set[str] = set()
    errors: list[str] = []
    loop = asyncio.get_running_loop()
    for ns in ns_names:
        try:
            r = await RESOLVER.resolve(ns, "A")
            ns_ip = r[0].address
        except Exception:
            continue

        def _xfr(ns_ip=ns_ip):
            out = []
            for rrset in dns.query.xfr(ns_ip, domain, timeout=4.0, lifetime=10.0):
                out.append(rrset)
            return out

        try:
            rrsets = await loop.run_in_executor(None, _xfr)
            for rrset in rrsets:
                name = str(rrset.name).rstrip(".").lower()
                if name.endswith(domain):
                    hosts.add(name)
                if rrset.rdtype in (dns.rdatatype.A, dns.rdatatype.AAAA,
                                    dns.rdatatype.CNAME, dns.rdatatype.MX):
                    for rd in rrset:
                        t = str(getattr(rd, "target", getattr(rd, "address", ""))).rstrip(".").lower()
                        if t.endswith(domain):
                            hosts.add(t)
        except Exception as e:
            errors.append(f"{ns}: {_err_str(e)}")
    hosts.discard(domain)
    return {"hosts": sorted(hosts)[:500], "ns": ns_names,
            "error": None if hosts else ("; ".join(errors)[:160] or "axfr: refused")}


async def ptr_name(ip: str) -> str | None:
    """Reverse DNS for an IP - hosting providers often name servers after
    their customer's domain (mail.example.com, host-1-2-3-4.example.com)."""
    import dns.reversename
    try:
        rev = dns.reversename.from_address(ip)
        ans = await RESOLVER.resolve(rev, "PTR")
        return str(ans[0].target).rstrip(".").lower() or None
    except Exception:
        return None
