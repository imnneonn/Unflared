# Changelog

## 2.5.0
- Origin CA issuer detection (origin-only certificates served publicly)
- Dangling-CNAME subdomain takeover detection (23 services)
- Asset/JS/robots/sitemap link mining
- Pluggable passive sources: RapidDNS, HackerTarget, SecurityTrails,
  VirusTotal, Censys, ZoomEye, FOFA
- Permutation scanning, AXFR attempts, PTR sibling mining
- IPv6 (AAAA) resolution and verification end to end
- JA4S-style TLS + HTTP header-order fingerprints, service banners (deep)
- Scheduled re-scans with webhook alerts (generic/Slack/Discord)
- HTML/Markdown reports with remediation advice; CI exit-code gates
- Triage marks + allowlists with score suppression and live rescore
- Dashboard: Ops tab (schedules, alerts, saved scans, timeline diff,
  allowlists), node drawer, cluster-by-source graph, PNG export,
  "Aurora" visual redesign
- Dashboard: instant, clean scan cancellation (in-flight lookups aborted,
  no error on cancel, status + batch row marked cancelled)

## 2.0.0
- Shodan cert + favicon search, OTX passive DNS (key-gated)
- TLS cert SAN harvesting with SNI probing + sibling expansion
- CDN/WAF fingerprinting (proxied = zero exposure weight)
- Favicon pivot (Shodan-compatible mmh3 hash)
- Origin-revealing subdomain patterns + numeric fleet variants
- Shodan InternetDB enrichment, header hints, deep-scan extras

## 1.0.0
- crt.sh + wordlist discovery, SPF/MX mining, wildcard detection
- Page-hash/title/length verification, JARM + exact-cert deep checks
- Exposure scoring, history diffing, local dashboard, batch + CSV
