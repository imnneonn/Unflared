"""Scan reports (v2.5): self-contained HTML or Markdown, with per-finding
remediation advice so a report is actionable, not just a list.
"""
from __future__ import annotations

import html as _html

REMEDIATION = {
    "page-hash": "Proxy this hostname through Cloudflare (orange-cloud the record), "
                 "or firewall the origin to Cloudflare's published IP ranges only.",
    "page-title": "Proxy this hostname through Cloudflare, or firewall the origin to "
                  "Cloudflare's published IP ranges only.",
    "page-length": "Proxy this hostname through Cloudflare, or firewall the origin to "
                   "Cloudflare's published IP ranges only.",
    "page-default": "Remove or proxy this host; a default page still confirms the "
                    "server answers for your domain.",
    "cert-san": "The origin's certificate names your domain. Proxy the record and "
                "restrict direct access; consider re-issuing the cert without public "
                "DNS pointing at the origin.",
    "origin-ca": "A Cloudflare Origin CA certificate is served on a public IP - this "
                 "is the origin itself. Firewall it to Cloudflare ranges only.",
    "favicon": "Same application fingerprint as the live site. Proxy the record or "
               "firewall the origin to Cloudflare ranges.",
    "jarm": "TLS stack matches the live site. Proxy the record or firewall the origin.",
    "tls-cert": "Identical certificate at domain and IP. Proxy the record or firewall "
                "the origin to Cloudflare ranges.",
    "dangling-cname": "Reclaim the service resource (bucket/app/site) or delete the "
                      "dangling CNAME record - anyone can register it today.",
    "cdn-headers": "Informational: this host sits behind another CDN/WAF, not exposed.",
}
DEFAULT_FIX = "Review this host: proxy it through Cloudflare or restrict direct " \
              "access to the origin."


def fix_for(f: dict) -> str:
    if f.get("kind") == "takeover":
        return REMEDIATION["dangling-cname"]
    if f.get("verdict") == "proxied":
        return REMEDIATION["cdn-headers"]
    return REMEDIATION.get(f.get("method"), DEFAULT_FIX)


def _meta_lines(s: dict) -> list[str]:
    lines = [
        f"score {s.get('score')}/100 - {s.get('verdict')}",
        f"{s.get('candidates_checked')} hostnames checked, "
        f"{s.get('ips_verified')} IPs verified, "
        f"{s.get('proxied_addresses')} behind Cloudflare, "
        f"{s.get('other_cdn_addresses')} behind other CDNs",
        f"scan time {s.get('timestamp')} ({s.get('duration_s')}s, "
        f"{'deep' if s.get('deep') else 'standard'})",
    ]
    if s.get("wildcard"):
        lines.append("wildcard DNS active - matching candidates filtered/reduced")
    if s.get("suppressed_count"):
        lines.append(f"{s['suppressed_count']} finding(s) suppressed by triage/allowlist")
    return lines


def render_md(s: dict) -> str:
    out = [f"# Unflared report - {s.get('domain')}", ""]
    out += [f"- {l}" for l in _meta_lines(s)]
    out += ["", "## Techniques", "", ", ".join(s.get("techniques") or []), ""]
    if s.get("changes"):
        out += ["## Changes since previous scan", ""]
        out += [f"- {c}" for c in s["changes"]]
        out += [""]
    out += ["## Findings", ""]
    if not s.get("findings"):
        out += ["No exposed origins found.", ""]
    for f in s.get("findings") or []:
        hi = (s.get("hostinfo") or {}).get(f.get("ip")) or {}
        tag = " (suppressed)" if f.get("suppressed") else ""
        out += [f"### {f.get('host')} @ {f.get('ip') or '-'}{tag}", "",
                f"- verdict: **{f.get('verdict')}** (confidence {f.get('confidence')}, "
                f"signal `{f.get('method')}`)" +
                (f", kind: {f['kind']}" if f.get("kind") else ""),
                f"- {f.get('detail')}",
                f"- hosting: {hi.get('org') or '?'} {hi.get('asn') or ''} "
                f"{hi.get('country') or ''}".strip(),
                f"- **fix:** {fix_for(f)}", ""]
    if s.get("spf_records"):
        out += ["## SPF / TXT records", "", "```", *s["spf_records"], "```", ""]
    return "\n".join(out)


_CSS = """
body{background:#0a0813;color:#e9eaf6;font:14px/1.6 'Segoe UI',system-ui,sans-serif;
margin:0;padding:32px}
.wrap{max-width:900px;margin:0 auto}
h1{font-size:24px;margin:0 0 4px} h2{font-size:13px;letter-spacing:2px;
text-transform:uppercase;color:#8d92b0;margin:28px 0 10px}
.score{font-size:40px;font-weight:800}
.clear{color:#2dd4bf}.exposed{color:#f43f5e}.suspicious{color:#fb923c}.error{color:#c084fc}
.meta{color:#8d92b0;font-size:12.5px}
.card{border:1px solid rgba(255,255,255,.09);border-left:3px solid #f43f5e;
border-radius:12px;padding:14px 16px;margin:10px 0;background:rgba(255,255,255,.04)}
.card.weak{border-left-color:#fbbf24}.card.likely{border-left-color:#fb923c}
.card.proxied{border-left-color:#fb923c;opacity:.75}.card.suppressed{opacity:.5}
.host{font-weight:700;font-family:ui-monospace,Menlo,monospace}
.ip{color:#2dd4bf;font-family:ui-monospace,Menlo,monospace}
.badge{font-size:10px;letter-spacing:1px;text-transform:uppercase;border:1px solid
currentColor;border-radius:999px;padding:2px 9px;margin-right:6px}
.fix{color:#9ef5e3;font-size:12.5px;margin-top:6px}
.dim{color:#8d92b0;font-size:12px}
pre{background:rgba(0,0,0,.3);padding:10px 14px;border-radius:10px;font-size:12px;
overflow-x:auto}
"""


def render_html(s: dict) -> str:
    e = _html.escape
    verdict = s.get("verdict") or "error"
    cards = []
    for f in s.get("findings") or []:
        hi = (s.get("hostinfo") or {}).get(f.get("ip")) or {}
        cls = f.get("verdict") or "weak"
        if f.get("suppressed"):
            cls += " suppressed"
        badges = f'<span class="badge">{e(f.get("verdict") or "")}</span>'
        if f.get("kind") == "takeover":
            badges += '<span class="badge">takeover</span>'
        if f.get("suppressed"):
            badges += f'<span class="badge">triage: {e(f.get("triage") or "")}</span>'
        if f.get("historical"):
            badges += '<span class="badge">historical</span>'
        cards.append(
            f'<div class="card {cls}"><div>{badges}'
            f'<span class="host">{e(f.get("host") or "")}</span> '
            f'<span class="ip">{e(f.get("ip") or "-")}</span></div>'
            f'<div class="dim">{e(f.get("detail") or "")}</div>'
            f'<div class="dim">hosting: {e(hi.get("org") or "?")} '
            f'{e(hi.get("asn") or "")} {e(hi.get("country") or "")}</div>'
            f'<div class="fix">fix: {e(fix_for(f))}</div></div>')
    if not cards:
        cards = ['<div class="dim">No exposed origins found.</div>']
    changes = "".join(f"<div class='dim'>{e(c)}</div>"
                      for c in s.get("changes") or [])
    spf = (f"<h2>SPF / TXT records</h2><pre>{e(chr(10).join(s['spf_records']))}</pre>"
           if s.get("spf_records") else "")
    meta = "".join(f"<div class='meta'>{e(l)}</div>" for l in _meta_lines(s))
    return f"""<!DOCTYPE html><html><head><meta charset="utf-8">
<title>Unflared report - {e(s.get('domain') or '')}</title><style>{_CSS}</style></head>
<body><div class="wrap">
<h1>Unflared report &mdash; {e(s.get('domain') or '')}</h1>
<div class="score {verdict}">{s.get('score') if s.get('score') is not None else '-'}<span
 style="font-size:16px;color:#8d92b0">/100 {e(verdict)}</span></div>
{meta}
<h2>Techniques</h2><div class="dim">{e(', '.join(s.get('techniques') or []))}</div>
{('<h2>Changes since previous scan</h2>' + changes) if changes else ''}
<h2>Findings</h2>{''.join(cards)}
{spf}
<div class="dim" style="margin-top:24px">generated by Unflared v2 &mdash;
defensive use on domains you own or are authorized to test</div>
</div></body></html>"""
