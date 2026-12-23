"""CLI: quick checks and machine-readable JSON for piping.

  python -m unflared example.com
  python -m unflared example.com --deep --json
  python -m unflared --batch domains.txt --json > results.jsonl
"""
from __future__ import annotations

import argparse
import asyncio
import json
import sys
import time
from pathlib import Path

from .candidates import parse_batch_text
from .engine import run_batch, scan_domain, ScanCancelled, _Cancel

COLORS = {
    "clear": "\033[36m", "exposed": "\033[31m", "suspicious": "\033[33m",
    "error": "\033[35m", "confirmed": "\033[1;31m", "likely": "\033[0;31m",
    "weak": "\033[33m", "reset": "\033[0m", "dim": "\033[2m", "bold": "\033[1m",
    "green": "\033[32m",
}


def _c(code: str, s: str) -> str:
    if not sys.stderr.isatty():
        return s
    return f"{COLORS.get(code, '')}{s}{COLORS['reset']}"


def print_progress(ev: dict) -> None:
    t = ev.get("type")
    if t == "stage":
        print(_c("dim", f"  [{ev['stage']}] {ev['message']}"), file=sys.stderr)
    elif t == "wildcard" and ev.get("wildcard"):
        print(_c("suspicious", f"  ! wildcard DNS detected: *.domain answers "
                               f"{', '.join(ev['ips'] or [])}"), file=sys.stderr)
    elif t == "dns" and ev.get("ips"):
        if ev.get("cloudflare"):
            cf = "behind Cloudflare"
        elif ev.get("cdn"):
            cf = f"behind {ev['cdn']}"
        else:
            cf = _c("exposed", "NOT behind Cloudflare")
        print(f"  {ev['host']:<40} {' -> '.join(ev['chain'][:3]):<50} "
              f"{', '.join(ev['ips'])[:40]:<40} {cf}", file=sys.stderr)
    elif t == "finding":
        f = ev["finding"]
        color = {"confirmed": "confirmed", "likely": "likely", "weak": "weak",
                 "proxied": "green"}.get(f["verdict"], "weak")
        kind = "TAKEOVER" if f.get("kind") == "takeover" else f["verdict"].upper()
        print(f"  {_c(color, kind):<18} {f['host']} @ {f['ip']} "
              f"conf={f['confidence']}", file=sys.stderr)
        print(_c("dim", f"      {f['detail']}"), file=sys.stderr)
        if f.get("hostinfo") and f["hostinfo"].get("org"):
            hi = f["hostinfo"]
            loc = ", ".join(x for x in (hi.get("city"), hi.get("country")) if x)
            print(_c("dim", f"      hosting: {hi.get('org')} {hi.get('asn') or ''} "
                            f"{('[' + loc + ']') if loc else ''}"), file=sys.stderr)
        if f.get("ports_open"):
            print(_c("dim", f"      open ports: {', '.join(map(str, f['ports_open']))}"),
                  file=sys.stderr)
        if f.get("jarm_match") is True:
            print(_c("dim", "      JARM fingerprints match"), file=sys.stderr)
        if f.get("cert_san_match") is True:
            print(_c("dim", "      TLS certificate names the domain"), file=sys.stderr)
        if f.get("origin_ca") is True:
            print(_c("confirmed", "      Cloudflare Origin CA cert - this IS the origin"),
                  file=sys.stderr)
        if f.get("ja4s_match") is True:
            print(_c("dim", "      JA4S TLS fingerprints match"), file=sys.stderr)
        if f.get("banners"):
            print(_c("dim", "      banners: " + "; ".join(
                f"{p}:{b[:40]}" for p, b in list(f["banners"].items())[:4])), file=sys.stderr)
        if f.get("favicon_match") is True:
            print(_c("dim", "      favicon matches the live site"), file=sys.stderr)
        if f.get("internetdb", {}).get("vulns"):
            print(_c("exposed", f"      Shodan vulns: {', '.join(f['internetdb']['vulns'][:6])}"),
                  file=sys.stderr)
    elif t == "batch":
        idx, tot = ev["index"] + 1, ev["total"]
        print(_c("bold", f"\n[{idx}/{tot}] {ev['domain']} - {ev['state']}"), file=sys.stderr)


def print_summary(s: dict) -> None:
    verdict = s.get("verdict", "?")
    score = s.get("score")
    bar = _c("dim", "(" + ("#" * int((score or 0) / 5)).ljust(20, "-") + ")") if score is not None else ""
    color = {"clear": "clear", "exposed": "exposed", "suspicious": "suspicious",
             "error": "error"}.get(verdict, "dim")
    print(f"\n{_c('bold', s['domain'])}: {_c(color, verdict.upper())} "
          f"score={score if score is not None else '-'} {bar}", file=sys.stderr)
    if s.get("wildcard"):
        print(_c("suspicious", "wildcard DNS active - findings filtered accordingly"),
              file=sys.stderr)
    extras = []
    if s.get("other_cdn_addresses"):
        extras.append(f"{s['other_cdn_addresses']} behind other CDNs")
    if s.get("passive_records"):
        extras.append(f"{s['passive_records']} passive-DNS records")
    if s.get("shodan_enabled"):
        extras.append(f"Shodan: {len(s.get('shodan_ips') or [])} IPs")
    if s.get("favicon_hash") is not None:
        extras.append(f"favicon hash {s['favicon_hash']}")
    if s.get("takeovers"):
        extras.append(f"{len(s['takeovers'])} dangling CNAME(s): "
                      + ", ".join(t["host"] for t in s["takeovers"]))
    if s.get("ipv6_candidates"):
        extras.append(f"{s['ipv6_candidates']} IPv6 candidates")
    if s.get("suppressed_count"):
        extras.append(f"{s['suppressed_count']} suppressed by triage")
    if s.get("mined_hosts"):
        extras.append(f"{s['mined_hosts']} hosts mined from site assets")
    if extras:
        print(_c("dim", "  " + " · ".join(extras)), file=sys.stderr)
    for ch in s.get("changes") or []:
        print(_c("dim", f"  change: {ch}"), file=sys.stderr)


def parse_domains(text: str) -> list[str]:
    return parse_batch_text(text)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        prog="unflared",
        description="Find the origin server hiding behind Cloudflare (and "
                    "everything else that forgot to be proxied).")
    ap.add_argument("domain", nargs="?", help="domain to scan")
    ap.add_argument("--batch", metavar="FILE", help="file with one domain per "
                    "line (# comments, duplicates filtered)")
    ap.add_argument("--deep", action="store_true",
                    help="screenshots (wkhtmltoimage), JARM, common-port probe, "
                    "Shodan InternetDB on confirmed exposures")
    ap.add_argument("--shodan-key", default=None,
                    help="Shodan API key for cert/favicon search "
                    "(or set SHODAN_API_KEY)")
    ap.add_argument("--otx-key", default=None,
                    help="AlienVault OTX API key for passive DNS history "
                    "(or set OTX_API_KEY)")
    ap.add_argument("--json", action="store_true",
                    help="machine-readable JSON on stdout (one summary per "
                    "line for batches), progress on stderr")
    ap.add_argument("--report", metavar="PATH", default=None,
                    help="write a report for the scan (.html or .md)")
    ap.add_argument("--report-dir", metavar="DIR", default=None,
                    help="write one report per domain into DIR (batch mode)")
    ap.add_argument("--fail-on", choices=["exposed", "suspicious", "any"],
                    default=None, help="exit 3 when the verdict is at least "
                    "this severe (CI gate)")
    ap.add_argument("--fail-score", type=int, default=None, metavar="N",
                    help="exit 3 when the exposure score reaches N (CI gate)")
    ap.add_argument("--webhook", default=None, metavar="URL",
                    help="POST an alert to this webhook (generic/Slack/Discord) "
                    "on new exposures or a score increase")
    ap.add_argument("--allow-ip", action="append", default=[], metavar="IP",
                    help="allowlist an expected origin IP for the scanned "
                    "domain (persisted; suppresses its findings)")
    ap.add_argument("--allow-host", action="append", default=[], metavar="HOST",
                    help="allowlist a hostname for the scanned domain")
    ap.add_argument("--schedule-add", metavar="SPEC", default=None,
                    help="add a re-scan schedule, e.g. "
                    "'name=nightly;domains=a.com,b.com;every=6h;deep;webhook=URL' "
                    "(also daily=HH:MM, weekly=mon@HH:MM)")
    ap.add_argument("--schedule-list", action="store_true",
                    help="list scheduled re-scans")
    ap.add_argument("--schedule-remove", metavar="ID", default=None,
                    help="delete a schedule by id")
    ap.add_argument("--schedule-run", metavar="ID", default=None,
                    help="run a schedule now, once")
    ap.add_argument("--dashboard", action="store_true",
                    help="start the local web dashboard instead")
    ap.add_argument("--port", type=int, default=8478, help="dashboard port")
    ap.add_argument("--data-dir", default=None, help="override history/data dir")
    args = ap.parse_args(argv)

    if args.data_dir:
        import os
        os.environ["UNFLARED_DATA"] = str(Path(args.data_dir).expanduser())

    # ---- schedule management (no scan needed) -------------------------------
    from . import scheduler, triage, reports
    if args.schedule_list:
        for s in scheduler.load():
            nxt = time.strftime("%Y-%m-%d %H:%M", time.localtime(s["next_run"]))
            print(f"{s['id']}  {s['name']:<24} {','.join(s['domains']):<40} "
                  f"{s['mode']:<7} next={nxt} last_score={s['last_score']} "
                  f"{'deep' if s['deep'] else ''} {'webhook' if s['webhook'] else ''}")
        if not scheduler.load():
            print("no schedules")
        return 0
    if args.schedule_add:
        s = scheduler.add(args.schedule_add)
        print(f"added schedule {s['id']} ({s['name']}), next run "
              f"{time.strftime('%Y-%m-%d %H:%M', time.localtime(s['next_run']))}")
        return 0
    if args.schedule_remove:
        print("removed" if scheduler.remove(args.schedule_remove) else "not found")
        return 0
    if args.schedule_run:
        s = scheduler.get(args.schedule_run)
        if not s:
            print("no such schedule", file=sys.stderr)
            return 2
        asyncio.run(scheduler.run_schedule(s, on_event=print_progress))
        return 0

    if args.dashboard or (not args.domain and not args.batch):
        from .server import serve
        serve(port=args.port)
        return 0

    def ci_exit(results: list[dict]) -> int:
        """0 ok, 1 scan error, 3 CI gate tripped."""
        rank = {"clear": 0, "suspicious": 1, "exposed": 2}
        gate = {"exposed": 2, "suspicious": 1, "any": 0}[args.fail_on] \
            if args.fail_on else None
        for r in results:
            if gate is not None and r.get("verdict") in rank and rank[r["verdict"]] >= gate:
                return 3
            if args.fail_score is not None and (r.get("score") or 0) >= args.fail_score:
                return 3
        return 1 if any(r.get("verdict") == "error" for r in results) else 0

    def write_report(summary: dict, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.suffix.lower() in (".md", ".markdown"):
            path.write_text(reports.render_md(summary))
        else:
            path.write_text(reports.render_html(summary))
        print(_c("dim", f"  report: {path}"), file=sys.stderr)

    if args.batch:
        text = Path(args.batch).read_text() if args.batch != "-" else sys.stdin.read()
        domains = parse_domains(text)
        if not domains:
            print("no domains in batch file", file=sys.stderr)
            return 2
        for d in domains:
            for ip in args.allow_ip:
                triage.set_allow(d, "ip", ip)
            for h in args.allow_host:
                triage.set_allow(d, "host", h)
        print(_c("dim", f"batch: {len(domains)} domains, deep={args.deep}"),
              file=sys.stderr)

        async def go():
            cancel = _Cancel()
            try:
                return await run_batch(domains, deep=args.deep,
                                       shodan_key=args.shodan_key,
                                       otx_key=args.otx_key,
                                       webhook=args.webhook,
                                       on_event=print_progress, cancel=cancel)
            except ScanCancelled:
                return []

        results = asyncio.run(go())
        if args.json:
            for r in results:
                print(json.dumps(r))
        else:
            for r in results:
                print_summary(r)
        if args.report_dir:
            for r in results:
                write_report(r, Path(args.report_dir) / f"{r['domain']}.html")
        return ci_exit(results)

    if args.domain:
        for ip in args.allow_ip:
            triage.set_allow(args.domain, "ip", ip)
        for h in args.allow_host:
            triage.set_allow(args.domain, "host", h)

        async def go():
            return await scan_domain(args.domain, deep=args.deep,
                                     shodan_key=args.shodan_key,
                                     otx_key=args.otx_key,
                                     webhook=args.webhook,
                                     on_event=None if args.json else print_progress)
        summary = asyncio.run(go())
        if args.json:
            print(json.dumps(summary))
        else:
            print_summary(summary)
        if args.report:
            write_report(summary, Path(args.report))
        return ci_exit([summary])
    return 2


if __name__ == "__main__":
    sys.exit(main())
