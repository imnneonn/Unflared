"""Scan engine (v2.5): orchestrates discovery, resolution, verification,
scoring and history for one domain at a time, emitting a stream of events
for both the dashboard (WebSocket) and the CLI.

Techniques on top of v1:
  - origin-revealing subdomain patterns (+ numeric fleet variants)
  - passive DNS history (AlienVault OTX, free key)
  - Shodan certificate search + favicon-hash search (API key)
  - TLS certificate SAN harvesting with SNI probing (+ sibling expansion)
  - Cloudflare Origin CA issuer detection (origin-only certificates)
  - favicon pivot comparison (Shodan-compatible hash, no key needed)
  - CDN/WAF fingerprinting (CNAME patterns, published ranges, headers)
  - Shodan InternetDB enrichment on confirmed exposures (deep, free)
v2.5 adds:
  - pluggable passive/search sources (RapidDNS, HackerTarget, SecurityTrails,
    VirusTotal, Censys, ZoomEye, FOFA)
  - asset/JS/robots/sitemap link mining
  - dangling-CNAME subdomain-takeover detection
  - permutation scanning of discovered hosts, AXFR attempts, PTR mining
  - IPv6 (AAAA) resolution end to end
  - JA4S / HTTP-header fingerprints + service banners (deep)
  - triage/allowlist suppression, webhook alerts, scheduled re-scans
"""
from __future__ import annotations

import asyncio
import contextlib
import os
import time
from pathlib import Path
from typing import Awaitable, Callable

from . import dnsutils
from . import candidates as cand_mod
from . import cloudflare
from . import cdn as cdn_mod
from . import favicon as fav
from . import hostinfo
from . import mining
from . import otx
from . import permutations
from . import scheduler
from . import shodan
from . import sources
from . import takeover
from . import triage
from . import verify as vfy
from .score import score_domain, band
from . import history as hist

CONCURRENCY = 8
MAX_SAN_SIBLINGS = 20
MAX_EXPANSION = 400

Event = Callable[[dict], None] | Awaitable


class ScanCancelled(Exception):
    pass


def default_data_dir() -> Path:
    return Path(os.environ.get("UNFLARED_DATA",
                               "~/.local/share/unflared-v2")).expanduser()


def _shots_dir(data_dir: Path) -> Path:
    return data_dir / "shots"


class _Cancel:
    def __init__(self):
        self._evt = asyncio.Event()

    def cancel(self):
        self._evt.set()

    @property
    def cancelled(self) -> bool:
        return self._evt.is_set()

    def check(self):
        if self._evt.is_set():
            raise ScanCancelled()

    async def wait(self):
        await self._evt.wait()


def _has_cancel(exc: BaseException) -> bool:
    """True if exc is (or wraps, e.g. in an ExceptionGroup) a ScanCancelled."""
    if isinstance(exc, ScanCancelled):
        return True
    if isinstance(exc, BaseExceptionGroup):
        return any(_has_cancel(e) for e in exc.exceptions)
    return False


async def scan_domain(
    domain_raw: str,
    *,
    deep: bool = False,
    shodan_key: str | None = None,
    otx_key: str | None = None,
    webhook: str | None = None,
    on_event: Callable[[dict], None] | None = None,
    cancel: _Cancel | None = None,
    data_dir: Path | None = None,
) -> dict:
    """Scan one domain with prompt cancellation.

    The scan body runs as a task raced against ``cancel``: as soon as cancel
    fires, every in-flight lookup is cancelled and ScanCancelled is raised
    immediately, regardless of which stage the scan is in.
    """
    cancel = cancel or _Cancel()
    if cancel.cancelled:
        raise ScanCancelled()
    inner = asyncio.ensure_future(_scan_domain(
        domain_raw, deep=deep, shodan_key=shodan_key, otx_key=otx_key,
        webhook=webhook, on_event=on_event, cancel=cancel, data_dir=data_dir))
    waiter = asyncio.ensure_future(cancel.wait())
    try:
        done, _ = await asyncio.wait({inner, waiter},
                                     return_when=asyncio.FIRST_COMPLETED)
        if inner in done:
            try:
                return inner.result()
            except BaseExceptionGroup as eg:
                if _has_cancel(eg):
                    raise ScanCancelled() from None
                raise
        inner.cancel()
        with contextlib.suppress(BaseException):
            await inner
        raise ScanCancelled()
    finally:
        waiter.cancel()
        if not inner.done():
            inner.cancel()
        with contextlib.suppress(BaseException):
            await waiter


async def _scan_domain(
    domain_raw: str,
    *,
    deep: bool = False,
    shodan_key: str | None = None,
    otx_key: str | None = None,
    webhook: str | None = None,
    on_event: Callable[[dict], None] | None = None,
    cancel: _Cancel | None = None,
    data_dir: Path | None = None,
) -> dict:
    """Scan one domain. Returns the summary dict; every intermediate step is
    pushed to on_event as it happens."""
    cancel = cancel or _Cancel()
    data_dir = data_dir or default_data_dir()
    shots_dir = _shots_dir(data_dir)
    key = shodan.get_key(shodan_key)
    okey = otx.get_key(otx_key)

    domain = cand_mod.normalize_domain(domain_raw)
    emit_raw = on_event
    t0 = time.time()

    def emit(e):
        if emit_raw:
            e.setdefault("domain", domain or domain_raw)
            emit_raw(e)

    def ev(type_: str, **kw):
        emit({"type": type_, **kw})

    if not domain:
        ev("error", message=f"invalid domain: {domain_raw!r}")
        return {"domain": domain_raw, "verdict": "error", "score": None,
                "error": "invalid domain"}

    src_enabled = sources.enabled_sources()
    techniques = ["crt.sh", "subdomain patterns", "origin-revealing patterns",
                  "SPF/TXT mining", "MX hosts",
                  "CDN/WAF fingerprinting", "TLS cert SAN harvest",
                  "Origin CA issuer check", "favicon pivot",
                  "asset/link mining", "dangling-CNAME takeover check",
                  "AXFR attempt", "PTR mining", "IPv6 (AAAA) resolution",
                  "permutation scanning",
                  "passive sources: " + "+".join(src_enabled)]
    if okey:
        techniques.append("passive DNS (OTX)")
    if key:
        techniques += ["Shodan cert search", "Shodan favicon search"]
    if deep:
        techniques += ["JARM", "JA4S", "HTTP header fingerprint",
                       "service banners", "port probe", "Shodan InternetDB"]
        if vfy.wkhtmltoimage_available():
            techniques.append("screenshots")

    ev("stage", stage="start", message=f"scanning {domain}"
       + (" (deep)" if deep else "") + (" +shodan" if key else ""))

    # ---- baseline + wildcard + favicon (in parallel) ------------------------
    cancel.check()
    ev("stage", stage="baseline", message="fetching live site + wildcard check + favicon")
    async with asyncio.TaskGroup() as tg:
        baseline_t = tg.create_task(vfy.fetch_baseline(domain))
        wildcard_t = tg.create_task(dnsutils.wildcard_check(domain))
        favicon_t = tg.create_task(fav.fetch_favicon(f"https://{domain}"))
        baseline = await baseline_t
        if not baseline.ok:
            wc = await wildcard_t
            favicon_t.cancel()
            ev("wildcard", **wc)
            ev("error", message="could not fetch the live site - is the domain up?")
            return {"domain": domain, "verdict": "error", "score": None,
                    "wildcard": wc.get("wildcard"), "error": "baseline fetch failed"}
        wc = await wildcard_t
        icon = await favicon_t
    wildcard, wildcard_ips = wc["wildcard"], wc["ips"]
    ev("wildcard", **wc)
    favicon_hash = fav.shodan_hash(icon) if icon else None
    ev("stage", stage="baseline-ok", message="live site baseline captured",
       baseline={"title": baseline.title, "status": baseline.status,
                 "body_len": baseline.body_len,
                 "default": baseline.default_page,
                 "favicon_hash": favicon_hash})

    # ---- candidate discovery ------------------------------------------------
    cancel.check()
    ev("stage", stage="discover",
       message="crt.sh + patterns + SPF/MX + mining + sources"
       + (" + passive DNS" if okey else "") + (" + Shodan" if key else ""))
    async with asyncio.TaskGroup() as tg:
        spf_t = tg.create_task(dnsutils.spf_mine(domain))
        mx_t = tg.create_task(dnsutils.mx_hosts(domain))
        passive_t = tg.create_task(otx.passive_dns(domain, okey))
        srcs_t = tg.create_task(sources.collect(domain, favicon_hash))
        mined_t = tg.create_task(mining.mine(domain))
        axfr_t = tg.create_task(dnsutils.axfr(domain))
        mx = await mx_t
        passive = await passive_t
        if passive.get("error"):
            ev("stage", stage="passive-note", message=passive["error"])
        srcs = await srcs_t
        for note in srcs["notes"]:
            ev("stage", stage="source-note", message=note)
        mined = await mined_t
        axfr = await axfr_t
        if axfr["hosts"]:
            ev("stage", stage="axfr",
               message=f"zone transfer SUCCEEDED on {', '.join(axfr['ns'])}: "
                       f"{len(axfr['hosts'])} names dumped")
        spf = await spf_t
    groups = await cand_mod.discover(domain, mx, {}, passive=passive)
    groups["mined"] = set(mined["hosts"])
    groups["axfr"] = set(axfr["hosts"])
    groups["sources"] = set(srcs["hosts"])

    # Shodan searches (key-gated)
    shodan_ips: set[str] = set()
    shodan_notes: list[str] = []
    if key:
        cert_hits, err = await shodan.cert_search(domain, key)
        if err:
            shodan_notes.append(err)
        for h in cert_hits:
            if h.get("ip"):
                shodan_ips.add(h["ip"])
        if favicon_hash is not None:
            fav_ips, err2 = await shodan.favicon_search(favicon_hash, key)
            if err2:
                shodan_notes.append(err2)
            shodan_ips.update(fav_ips)
        ev("stage", stage="shodan",
           message=f"Shodan: {len(shodan_ips)} IPs from cert/favicon search"
           + (f" ({'; '.join(shodan_notes)})" if shodan_notes else ""))

    hosts: dict[str, str] = {}          # host -> source
    for source, names in groups.items():
        for h in sorted(names):
            if h not in hosts:
                hosts[h] = source
                ev("candidate", host=h, source=source)
    for h in spf.get("hosts") or []:
        if h not in hosts:
            hosts[h] = "spf"
            ev("candidate", host=h, source="spf")

    # direct IP candidates: SPF, historical (OTX), Shodan, sources, mined
    spf_ips = list(spf.get("ips") or [])
    historical_ips = set(passive.get("ips") or [])
    direct_ips: dict[str, str] = {}     # ip -> source label
    for ip in spf_ips:
        direct_ips.setdefault(ip, "spf")
    for ip in historical_ips:
        direct_ips.setdefault(ip, "passive-dns")
    for ip in shodan_ips:
        direct_ips.setdefault(ip, "shodan")
    for ip in srcs["ips"]:
        direct_ips.setdefault(ip, "sources")
    for ip in mined["ips"]:
        direct_ips.setdefault(ip, "mined")

    ev("stage", stage="candidates",
       message=f"{len(hosts)} hostnames, {len(direct_ips)} direct IP candidates",
       counts={s: len(n) for s, n in groups.items()},
       spf_records=spf.get("records") or [],
       passive_records=passive.get("records", 0),
       shodan_ips=len(shodan_ips))

    # ---- DNS resolution (A + AAAA) ------------------------------------------
    cancel.check()
    ev("stage", stage="resolve", message="resolving candidates (A + AAAA)")
    sem = asyncio.Semaphore(CONCURRENCY)
    results: list[dnsutils.Resolution] = []

    async def resolve_one(h: str, source: str):
        async with sem:
            cancel.check()
            r = await dnsutils.resolve_a(h)
            r.source = source  # type: ignore[attr-defined]
            results.append(r)
            cf_flags = [cloudflare.is_cloudflare(ip, data_dir) for ip in r.all_ips]
            other_cdn = cdn_mod.classify_chain(r.chain)
            ev("dns", host=h, source=source, ips=r.ips, ips6=r.ips6, chain=r.chain,
               error=r.error,
               cloudflare=bool(r.all_ips) and all(cf_flags),
               partial_cf=bool(r.all_ips) and any(cf_flags) and not all(cf_flags),
               cdn=other_cdn)

    async with asyncio.TaskGroup() as tg:
        for h, s in hosts.items():
            tg.create_task(resolve_one(h, s))

    # ---- dangling-CNAME takeover pass ---------------------------------------
    takeovers: list[dict] = []
    taken_hosts: set[str] = set()

    async def takeover_one(r: dnsutils.Resolution):
        async with sem:
            hit = await takeover.check_takeover(r.host, r.chain)
        if hit:
            taken_hosts.add(r.host)
            takeovers.append({"host": r.host, **hit})
            f = vfy.Finding(host=r.host, ip=(r.all_ips or [""])[0], chain=r.chain,
                            verdict="confirmed", confidence=0.9,
                            method="dangling-cname", kind="takeover",
                            takeover_service=hit["service"],
                            detail=f"CNAME ends at {hit['target']} which answers "
                                   f"with {hit['service']}'s unclaimed-resource "
                                   f"page ('{hit['evidence']}') - anyone can "
                                   f"register it")
            d = f.to_dict()
            if f.ip:
                d["hostinfo"] = await hostinfo.lookup(f.ip, data_dir)
            ev("finding", finding=d)
            findings.append(f)

    findings: list[vfy.Finding] = []
    async with asyncio.TaskGroup() as tg:
        for r in results:
            if takeover.service_for_chain(r.chain):
                tg.create_task(takeover_one(r))

    # group origin-candidate (host, ip) pairs, skipping Cloudflare + other CDNs
    origin_pairs: list[tuple[str, str]] = []
    proxied = 0
    other_cdn_count = 0
    ipv6_count = 0
    seen_ip_hosts: dict[str, list[str]] = {}
    for r in results:
        if r.host in taken_hosts:
            continue
        chain_cdn = cdn_mod.classify_chain(r.chain)
        for ip in r.all_ips:
            if ":" in ip:
                ipv6_count += 1
            if cloudflare.is_cloudflare(ip, data_dir):
                proxied += 1
                continue
            if chain_cdn or cdn_mod.classify_ip(ip, data_dir):
                other_cdn_count += 1
                continue
            if wildcard and ip in wildcard_ips:
                continue
            origin_pairs.append((r.host, ip))
            seen_ip_hosts.setdefault(ip, []).append(r.host)

    for ip, src in direct_ips.items():
        if cloudflare.is_cloudflare(ip, data_dir) or cdn_mod.classify_ip(ip, data_dir):
            continue
        if wildcard and ip in wildcard_ips:
            continue
        seen_ip_hosts.setdefault(ip, [])

    ev("stage", stage="verify",
       message=f"verifying {len(seen_ip_hosts)} origin candidates "
       f"({proxied} behind Cloudflare, {other_cdn_count} behind other CDNs, "
       f"{len(takeovers)} dangling CNAMEs)")

    # ---- verification (one per unique IP, reported per host) ----------------
    infos: dict[str, dict] = {}
    san_siblings: set[str] = set()

    async def verify_pair(ip: str):
        cancel.check()
        hosts_for_ip = seen_ip_hosts.get(ip) or []
        host = hosts_for_ip[0] if hosts_for_ip else f"direct:{ip}"
        chain = next((r.chain for r in results
                      if ip in r.all_ips and r.host == host), [host])
        f = await vfy.verify_ip(
            ip, domain, baseline, deep, shots_dir=shots_dir,
            favicon_hash=favicon_hash,
            shodan_hit=ip in shodan_ips,
            historical=ip in historical_ips,
            on_step=lambda m: ev("probe", host=host, ip=ip, message=m))
        if f is None:
            return
        for s in f.cert_sans:
            s = s.lower().lstrip("*.")
            if s.endswith(domain) and s != domain and s not in hosts:
                san_siblings.add(s)
        infos[ip] = await hostinfo.lookup(ip, data_dir)
        targets = hosts_for_ip or [f"direct:{ip}"]
        for h in targets:
            g = vfy.Finding(**{**f.to_dict(), "host": h})
            g.chain = chain if h == host else \
                next((r.chain for r in results if ip in r.all_ips and r.host == h), [h])
            if wildcard and ip in wildcard_ips:
                g.confidence = round(max(0.2, g.confidence * 0.85), 2)
                g.detail += "; wildcard DNS active for this zone"
                if g.verdict != "proxied":
                    g.verdict = ("confirmed" if g.confidence >= 0.7
                                 else "likely" if g.confidence >= 0.45 else "weak")
            findings.append(g)
            d = g.to_dict()
            d["hostinfo"] = infos[ip]
            ev("finding", finding=d)

    uniq_ips = sorted(seen_ip_hosts.keys())
    async with asyncio.TaskGroup() as tg:
        for ip in uniq_ips:
            tg.create_task(verify_pair(ip))

    # ---- PTR mining around candidate IPs ------------------------------------
    ptr_names: set[str] = set()

    async def ptr_one(ip: str):
        name = await dnsutils.ptr_name(ip)
        if name and name.endswith(domain) and name != domain and name not in hosts:
            ptr_names.add(name)

    async with asyncio.TaskGroup() as tg:
        for ip in uniq_ips[:40]:
            tg.create_task(ptr_one(ip))

    # ---- expansion: cert SAN siblings + PTR names + permutations ------------
    cancel.check()
    resolved_hosts = [r.host for r in results if r.resolved]
    permuted = permutations.permute(resolved_hosts, domain)
    expansion = sorted((san_siblings | ptr_names | set(permuted)) - set(hosts))
    expansion = expansion[:MAX_EXPANSION]
    siblings = sorted(san_siblings)[:MAX_SAN_SIBLINGS]
    if expansion:
        ev("stage", stage="expand",
           message=f"expansion: {len(siblings)} SAN siblings, {len(ptr_names)} PTR "
                   f"names, {len(permuted)} permutations -> {len(expansion)} new hosts")
        sib_results: list[dnsutils.Resolution] = []

        async def resolve_sib(h: str):
            async with sem:
                cancel.check()
                r = await dnsutils.resolve_a(h)
                sib_results.append(r)
                ev("dns", host=h, source="expansion", ips=r.ips, ips6=r.ips6,
                   chain=r.chain, error=r.error,
                   cloudflare=bool(r.all_ips) and all(
                       cloudflare.is_cloudflare(i, data_dir) for i in r.all_ips),
                   partial_cf=False, cdn=cdn_mod.classify_chain(r.chain))

        async with asyncio.TaskGroup() as tg:
            for h in expansion:
                tg.create_task(resolve_sib(h))
        new_ips: dict[str, list[str]] = {}
        for r in sib_results:
            for ip in r.all_ips:
                if cloudflare.is_cloudflare(ip, data_dir) or cdn_mod.classify_ip(ip, data_dir):
                    continue
                if ip in seen_ip_hosts:
                    continue
                new_ips.setdefault(ip, []).append(r.host)
        if new_ips:
            for ip, hs in new_ips.items():
                seen_ip_hosts[ip] = hs
            async with asyncio.TaskGroup() as tg:
                for ip in new_ips:
                    tg.create_task(verify_pair(ip))

    cancel.check()

    # ---- triage, score, history, summary ------------------------------------
    fd = [f.to_dict() for f in findings]
    suppressed = triage.apply(domain, fd, data_dir)
    s = score_domain(fd, wildcard)
    changes = hist.diff_and_tag(domain, fd, data_dir)
    summary = {
        "domain": domain,
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "deep": deep,
        "wildcard": wildcard,
        "wildcard_ips": wildcard_ips,
        "candidates_checked": len(hosts),
        "candidate_counts": {k: len(v) for k, v in groups.items()},
        "spf_ips": spf_ips,
        "spf_records": spf.get("records") or [],
        "passive_records": passive.get("records", 0),
        "historical_ips": sorted(historical_ips),
        "shodan_enabled": bool(key),
        "shodan_ips": sorted(shodan_ips),
        "shodan_notes": shodan_notes,
        "otx_enabled": bool(okey),
        "sources_enabled": src_enabled,
        "source_notes": srcs["notes"],
        "mined_hosts": len(mined["hosts"]),
        "mined_files": mined["files"],
        "axfr": {"hosts": len(axfr["hosts"]), "ns": axfr["ns"],
                 "error": axfr["error"]},
        "permuted_checked": len(permuted),
        "ptr_siblings": sorted(ptr_names),
        "ipv6_candidates": ipv6_count,
        "takeovers": takeovers,
        "suppressed_count": suppressed,
        "favicon_hash": favicon_hash,
        "cf_range_source": cloudflare.cloudflare_source(data_dir),
        "proxied_addresses": proxied,
        "other_cdn_addresses": other_cdn_count,
        "ips_verified": len(seen_ip_hosts),
        "san_siblings": siblings,
        "findings": fd,
        "hostinfo": infos,
        "changes": changes["changes"],
        "previous_score": changes["previous_score"],
        "previous_scan": changes["previous_scan"],
        "score": s["score"],
        "verdict": s["verdict"],
        "band": band(s["score"]),
        "duration_s": round(time.time() - t0, 1),
        "screenshot_support": vfy.wkhtmltoimage_available(),
        "techniques": techniques,
    }
    hist.record(domain, summary, data_dir)
    ev("score", score=s["score"], verdict=s["verdict"], band=summary["band"])
    ev("stage", stage="done", message=f"{s['verdict']} - score {s['score']}/100 "
       f"in {summary['duration_s']}s")
    ev("done", summary=summary)

    if webhook and scheduler.should_alert(summary):
        ok = await scheduler.send_alert(summary, webhook)
        scheduler.log_alert({"ts": summary["timestamp"], "schedule": "manual",
                             "domain": domain, "score": s["score"],
                             "verdict": s["verdict"],
                             "text": scheduler.alert_text(summary),
                             "delivered": ok}, data_dir)
    return summary


async def run_batch(
    domains: list[str],
    *,
    deep: bool = False,
    shodan_key: str | None = None,
    otx_key: str | None = None,
    webhook: str | None = None,
    on_event: Callable[[dict], None] | None = None,
    data_dir: Path | None = None,
    cancel: _Cancel | None = None,
) -> list[dict]:
    """Run domains one at a time through the same engine. Cancellation is
    immediate: the running domain is aborted, marked ``cancelled`` via an
    event, and ScanCancelled is raised."""
    cancel = cancel or _Cancel()
    results = []
    for i, d in enumerate(domains):
        if on_event:
            on_event({"type": "batch", "index": i, "total": len(domains),
                      "domain": d, "state": "started"})
        try:
            summary = await scan_domain(d, deep=deep, shodan_key=shodan_key,
                                        otx_key=otx_key, webhook=webhook,
                                        on_event=on_event,
                                        cancel=cancel, data_dir=data_dir)
        except ScanCancelled:
            if on_event:
                on_event({"type": "batch", "index": i, "total": len(domains),
                          "domain": d, "state": "cancelled"})
            raise
        results.append(summary)
        if on_event:
            on_event({"type": "batch", "index": i, "total": len(domains),
                      "domain": d, "state": "finished",
                      "verdict": summary.get("verdict"),
                      "score": summary.get("score")})
    return results
