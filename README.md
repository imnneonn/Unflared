# Unflared v2

**Find the origin server hiding behind Cloudflare — and everything else that
forgot to be proxied.**

If your site's real server IP is discoverable despite sitting behind
Cloudflare, anyone can skip the proxy entirely and hit your origin directly:
no WAF, no DDoS protection, no rate limiting. Unflared finds those leaks,
verifies them, scores them, and tracks them over time.

> ⚠️ **Defensive use only.** Run Unflared against domains you own or are
> explicitly authorized to test. Scanning third-party infrastructure without
> permission may be illegal in your jurisdiction.

```
┌─────────────────────────┐  candidates   ┌────────────┐  verified IPs  ┌──────────────┐
│ CT logs + patterns +    │ ────────────► │  verify    │ ─────────────► │ score + host │
│ SPF/MX + passive DNS +  │               │  engine    │                │ info + map   │
│ search engines + mining │               └────────────                └──────────────┘
└─────────────────────────┘
```

## Features

**Discovery**
- Certificate transparency logs (crt.sh) — every name ever certified for the zone
- Curated + origin-revealing subdomain patterns (`origin`, `direct`, `backend`,
  `unproxied`, `cpanel`, `ilo`, … plus numeric fleet variants)
- SPF/TXT mechanism mining (`ip4:`, `ip6:`, `a:`, `mx:`, `include:` hops) and MX hosts
- Passive DNS history (AlienVault OTX) and pluggable sources: RapidDNS,
  HackerTarget (keyless), SecurityTrails, VirusTotal, Censys, ZoomEye, FOFA (keyed)
- Shodan certificate + favicon-hash search (keyed)
- Asset/link mining: homepage HTML, same-origin JS bundles, robots.txt,
  sitemaps, security.txt, crossdomain.xml
- Permutation scanning of discovered hosts, AXFR attempts, reverse-DNS (PTR) mining
- Certificate SAN sibling expansion; IPv4 **and IPv6** end to end

**Verification** (strongest first)
- Page match: body hash / title / status+length against a live baseline,
  requested straight at the IP with your `Host` header
- TLS cert SAN match via SNI probing on 443/8443/2083/2087/9443/4443
- **Cloudflare Origin CA issuer detection** — that CA is only ever installed on
  origins, never served at the edge
- Favicon pivot (Shodan-compatible mmh3 hash)
- Deep: JARM, JA4S-style TLS server fingerprint, exact cert match,
  HTTP header-order fingerprint, service banners, port probe,
  Shodan InternetDB enrichment, screenshots (`wkhtmltoimage`)
- **CDN/WAF fingerprinting** (CNAME patterns, published IP ranges, response
  headers): hosts behind *another* proxy are reported as `proxied` with zero
  exposure weight — not cried up as leaks
- **Dangling-CNAME subdomain-takeover detection** (23 services), confirmed by
  the service's own unclaimed-resource page
- Wildcard DNS detection with filtering / confidence reduction

**Operations**
- Single 0–100 exposure score, history diffing, "new since last scan" badges
- Scheduled re-scans (`every=6h`, `daily=03:30`, `weekly=mon@09:00`) with
  webhook alerts (generic / Slack / Discord) on new exposures or score rises
- Triage & allowlists: mark findings false-positive / accepted / fixed,
  allowlist expected origins; suppressed findings stay visible but weigh 0
- HTML / Markdown reports with per-finding remediation advice
- CI gates: `--fail-on exposed|suspicious|any`, `--fail-score N` (exit code 3)
- Batch mode with CSV export; JSON output for piping
- Local-only dashboard (127.0.0.1): live network graph with node drawer and
  cluster-by-source layout, exposure gauge, world map, batch table, Ops tab
  (schedules, alert log, saved scans, timeline diff, allowlists)

## Install

Requires **Python 3.11+**.

```bash
git clone https://github.com/imnneonn/unflared-v2.git && cd unflared-v2
python -m venv .venv && . .venv/bin/activate
pip install .            # or: pip install -r requirements.txt
```

Optional, for deep-scan screenshots:

```bash
# Debian/Ubuntu:  sudo apt install wkhtmltopdf
# Arch (AUR):     paru -S wkhtmltopdf
# macOS:          brew install wkhtmltopdf
```

Without it, screenshots are skipped gracefully; everything else works.

## Quick start

```bash
unflared example.com                     # human-readable progress + summary
unflared example.com --deep --json       # machine-readable, deep verification
unflared --dashboard                     # http://127.0.0.1:8478 (local only)
unflared --batch domains.txt --json > results.jsonl
unflared example.com --report report.html --fail-on exposed
```

In source-checkout form the equivalent is `python -m unflared …`.

### API keys (all optional, all fail-soft)

| Env var | Unlocks |
|---|---|
| `SHODAN_API_KEY` | Shodan cert + favicon search (consumes query credits) |
| `OTX_API_KEY` | AlienVault OTX passive DNS history (free key) |
| `SECURITYTRAILS_API_KEY` | SecurityTrails subdomains |
| `VT_API_KEY` | VirusTotal subdomains |
| `CENSYS_API_ID` + `CENSYS_API_SECRET` | Censys certificate search |
| `ZOOMEYE_API_KEY` | ZoomEye cert + iconhash search |
| `FOFA_EMAIL` + `FOFA_KEY` | FOFA cert + icon_hash search |

Keys can also be passed per-run: `--shodan-key`, `--otx-key`. RapidDNS and
HackerTarget run keyless. **No key is ever stored by Unflared** — environment
or command line only; the dashboard's key fields live in page memory only.

### Schedules & alerts

```bash
unflared --schedule-add "name=nightly;domains=example.com;every=6h;deep;webhook=https://hooks.slack.com/services/…"
unflared --schedule-list
unflared --schedule-run <id>
unflared --schedule-remove <id>
```

Schedules are executed by the dashboard server process while it runs.
Alerts fire on new exposures or a score increase; the payload shape is
auto-detected for Slack / Discord / generic webhooks.

### Data & privacy

History, caches, screenshots, triage and schedules live in
`~/.local/share/unflared-v2/` (override with `--data-dir` or `UNFLARED_DATA`).
Nothing is uploaded anywhere except the queries each technique needs
(DNS, crt.sh, the enabled passive sources, IP geolocation lookups).

## Development

```bash
pip install -e .[dev]
pytest -q                # offline smoke tests
```

CI (GitHub Actions) runs the test suite on Python 3.11–3.13.

## How scoring works

Per finding: `confirmed` 32 × confidence, `likely` 18 ×, `weak` 7 ×,
`proxied` 0; takeover findings 30 × confidence. Bonuses: JARM +6, JA4S +4,
identical cert +4, Origin CA +4, cert SAN +3, favicon +3, Shodan-indexed +2,
sensitive open ports +2 each (cap +8). Historical-only DNS links ×0.8.
Wildcard DNS −12 overall. Suppressed (triaged/allowlisted) findings weigh 0.
Hard cap 100.

## Feature requests

Missing a technique, source, or dashboard nicety? Open an
[issue](https://github.com/imnneonn/unflared-v2/issues) and describe what you'd
like to see — feature requests are welcome and shape the roadmap.

## License

MIT — see [LICENSE](LICENSE).
