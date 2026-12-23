"""Origin verification: does a given IP actually serve this domain's site?

Signals, layered (strongest first):
  1. Page verification   - HTTP(S) straight at the IP with the domain's Host
     header, compared against a baseline of the real site (body hash, title,
     status+length).
  2. Certificate SANs    - TLS handshake with SNI=domain on web/TLS ports; a
     cert naming the domain is strong evidence even when HTTP says nothing.
  3. Favicon pivot       - same icon bytes (Shodan-style mmh3 hash) = same app.
  4. TLS fingerprint     - (deep) JARM comparison domain vs IP.
  5. Certificate match   - (deep) identical SHA-256 of the served certificate.

CDN/WAF awareness: responses are fingerprinted for other proxies (CloudFront,
Fastly, Akamai, Sucuri, ...). An IP behind another CDN is reported as
"proxied" (informational, zero exposure weight), not as a leak.

Deep-only extras: plain TCP connect on common ports, Shodan InternetDB
enrichment, and screenshot capture via wkhtmltoimage (if installed).
"""
from __future__ import annotations

import asyncio
import hashlib
import html
import re
import shutil
import socket
import ssl
from dataclasses import dataclass, field
from pathlib import Path

import httpx

from . import cdn as cdn_mod
from . import favicon as fav
from . import shodan

HTTP_TIMEOUT = 8.0
CONNECT_TIMEOUT = 3.0
JARM_TIMEOUT = 20.0

# Checked only on IPs already confirmed exposed. Plain TCP connect only -
# no banners, no service interaction.
COMMON_PORTS = [
    21, 22, 25, 80, 443, 465, 587, 993, 1433, 3306, 3389,
    5432, 6379, 8000, 8080, 8443, 8888, 9200,
]

# TLS ports harvested for certificate SANs (origins often only answer TLS).
CERT_PORTS = [443, 8443, 2083, 2087, 9443, 4443]

DEFAULT_PAGE_MARKERS = [
    "welcome to nginx", "apache2 default page", "it works!", "iis windows server",
    "welcome to your new domain", "index of /", "403 forbidden",
    "this is the default index page", "under construction", "coming soon",
    "future home of something quite cool", "domain is for sale", "parked",
    "test page for the apache", "no input file specified", "site temporarily unavailable",
    "the server is temporarily unable", "quick build something", "pageok",
]

# Response headers that sometimes leak backend identity directly.
HINT_HEADERS = ["x-powered-by", "x-backend-server", "x-upstream", "x-origin",
                "x-server", "x-aspnet-version", "x-generator", "x-drupal-cache",
                "x-varnish", "via", "x-runtime", "x-hostname"]


@dataclass
class PageProbe:
    ok: bool = False
    status: int | None = None
    title: str | None = None
    body_hash: str | None = None
    body_len: int = 0
    server: str | None = None
    default_page: bool = False
    error: str | None = None
    headers: dict = field(default_factory=dict)
    cdn: str | None = None


@dataclass
class Finding:
    host: str
    ip: str
    chain: list[str] = field(default_factory=list)
    verdict: str = "weak"          # confirmed | likely | weak | proxied
    confidence: float = 0.0
    method: str = ""               # page-hash | page-title | page-length | cert-san | favicon | tls-cert | jarm | cdn
    detail: str = ""
    ports_open: list[int] = field(default_factory=list)
    jarm_match: bool | None = None
    jarm_domain: str | None = None
    jarm_ip: str | None = None
    cert_match: bool | None = None
    cert_san_match: bool | None = None
    cert_sans: list[str] = field(default_factory=list)
    origin_ca: bool | None = None
    favicon_match: bool | None = None
    cdn: str | None = None
    header_hints: dict = field(default_factory=dict)
    shodan_hit: bool = False
    historical: bool = False
    internetdb: dict = field(default_factory=dict)
    screenshot: str | None = None
    default_page_served: bool = False
    kind: str = "origin"             # origin | takeover
    takeover_service: str | None = None
    ja4s_match: bool | None = None
    ja4s_domain: str | None = None
    ja4s_ip: str | None = None
    http_fp_match: bool | None = None
    http_fp_ip: str | None = None
    banners: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {k: v for k, v in self.__dict__.items()}


# ---------------------------------------------------------------------------
# Page fetching
# ---------------------------------------------------------------------------

_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)


def _looks_default(text: str) -> bool:
    low = (text or "")[:4000].lower()
    return any(m in low for m in DEFAULT_PAGE_MARKERS)


def _parse(resp: httpx.Response) -> PageProbe:
    p = PageProbe(ok=True, status=resp.status_code,
                  server=resp.headers.get("server"))
    p.headers = {k.lower(): v for k, v in resp.headers.items()}
    p.cdn = cdn_mod.classify_headers(resp.headers)
    try:
        body = resp.text
    except Exception:
        body = ""
    p.body_len = len(resp.content or b"")
    p.body_hash = hashlib.sha256(resp.content or b"").hexdigest()
    m = _TITLE_RE.search(body)
    if m:
        p.title = html.unescape(re.sub(r"\s+", " ", m.group(1))).strip()[:200] or None
    p.default_page = _looks_default(body)
    return p


async def fetch_baseline(domain: str) -> PageProbe:
    """The real site, fetched through the proxy - our comparison reference."""
    for scheme in ("https", "http"):
        try:
            async with httpx.AsyncClient(timeout=HTTP_TIMEOUT, follow_redirects=True, verify=True) as c:
                r = await c.get(f"{scheme}://{domain}/")
                return _parse(r)
        except Exception:
            continue
    return PageProbe(ok=False, error="baseline fetch failed")


def _url_host(ip: str) -> str:
    """IPv6 literals need brackets inside URLs."""
    return f"[{ip}]" if ":" in ip else ip


async def fetch_at_ip(ip: str, domain: str, scheme: str, port: int | None = None) -> PageProbe:
    """Request the IP directly but ask for the domain (Host header)."""
    url = f"{scheme}://{_url_host(ip)}" + (f":{port}" if port else "") + "/"
    try:
        async with httpx.AsyncClient(
            timeout=HTTP_TIMEOUT, follow_redirects=True, verify=False,
            headers={"Host": domain},
        ) as c:
            r = await c.get(url)
            return _parse(r)
    except Exception as e:
        return PageProbe(ok=False, error=type(e).__name__)


# ---------------------------------------------------------------------------
# TLS signals
# ---------------------------------------------------------------------------

def _sans_from_der(der: bytes) -> tuple[list[str], str]:
    """Extract DNS SANs + CN and the issuer CN from a DER certificate.
    getpeercert() returns {} under CERT_NONE, so we parse the DER ourselves."""
    try:
        from cryptography import x509
        from cryptography.x509.oid import NameOID
        cert = x509.load_der_x509_certificate(der)
        sans: list[str] = []
        try:
            ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
            sans = ext.value.get_values_for_type(x509.DNSName)
        except x509.ExtensionNotFound:
            pass
        try:
            cn = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
            if cn:
                v = cn[0].value
                if v and v not in sans:
                    sans.append(v)
        except Exception:
            pass
        issuer = ""
        try:
            icn = cert.issuer.get_attributes_for_oid(NameOID.COMMON_NAME)
            if icn:
                issuer = icn[0].value or ""
        except Exception:
            pass
        return sans, issuer
    except Exception:
        return [], ""


async def harvest_cert(host: str, port: int = 443, sni: str | None = None):
    """Connect with SNI (defaults to host) and return (sha256, san_list, issuer_cn).

    When probing a candidate IP we pass sni=domain: many origins only present
    the right certificate when asked for the right name.
    """
    def _do():
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((host, port), timeout=CONNECT_TIMEOUT) as sock:
            with ctx.wrap_socket(sock, server_hostname=sni or host) as s:
                der = s.getpeercert(binary_form=True)
                if not der:
                    return None, [], ""
                fp = hashlib.sha256(der).hexdigest()
                sans, issuer = _sans_from_der(der)
                return fp, sans, issuer
    try:
        return await asyncio.get_running_loop().run_in_executor(None, _do)
    except Exception:
        return None, [], ""


async def _cert_fingerprint(host: str, port: int = 443, sni: str | None = None) -> str | None:
    fp, _, _ = await harvest_cert(host, port, sni)
    return fp


def _san_covers(sans: list[str], domain: str) -> bool:
    d = domain.lower()
    for s in sans:
        s = s.lower().lstrip("*.")
        if s == d or d.endswith("." + s):
            return True
    return False


async def cert_san_probe(ip: str, domain: str, extra_port: int | None = None) -> tuple[bool, list[str], int | None, bool]:
    """Harvest certs on TLS ports with SNI=domain; does any name the domain?
    extra_port (the port that answered HTTP) is checked first. The fourth
    return value flags a Cloudflare Origin CA certificate - those are only
    ever installed on origins, never served at the edge."""
    ports = ([extra_port] if extra_port else []) + [p for p in CERT_PORTS if p != extra_port]
    for port in ports:
        fp, sans, issuer = await harvest_cert(ip, port, sni=domain)
        if fp and (sans or issuer):
            origin_ca = "cloudflare origin" in issuer.lower()
            if _san_covers(sans, domain):
                return True, sans, port, origin_ca
            return False, sans, port, origin_ca   # cert exists but for another name
    return False, [], None, False


async def jarm_fingerprint(host: str, port: int = 443) -> str | None:
    try:
        from jarm.scanner.scanner import Scanner
    except Exception:
        return None

    def _do():
        return asyncio.run(Scanner.scan_async(
            dest_host=host, dest_port=port, timeout=JARM_TIMEOUT,
            concurrency=5, suppress=True))

    try:
        res = await asyncio.get_running_loop().run_in_executor(None, _do)
        fp = res[0] if res else None
        return fp if fp and fp != "00000000000000000000000000000000000000000000000000000000000000" else fp
    except Exception:
        return None


# ---------------------------------------------------------------------------
# Deep extras
# ---------------------------------------------------------------------------

async def check_ports(ip: str, ports: list[int] | None = None) -> list[int]:
    """Plain TCP connect against a short list of common ports."""
    ports = ports or COMMON_PORTS

    async def probe(p: int) -> int | None:
        try:
            fut = asyncio.open_connection(ip, p)
            reader, writer = await asyncio.wait_for(fut, CONNECT_TIMEOUT)
            writer.close()
            return p
        except Exception:
            return None

    results = await asyncio.gather(*(probe(p) for p in ports))
    return sorted(p for p in results if p is not None)


def wkhtmltoimage_available() -> bool:
    return shutil.which("wkhtmltoimage") is not None


async def capture_screenshot(ip: str, domain: str, scheme: str, out_path: Path) -> str | None:
    """Render what the exposed IP is serving, using wkhtmltoimage with the
    domain injected as Host header so we capture the real vhost."""
    if not wkhtmltoimage_available():
        return None
    out_path.parent.mkdir(parents=True, exist_ok=True)
    url = f"{scheme}://{_url_host(ip)}/"
    cmd = [
        "wkhtmltoimage", "--quiet", "--width", "1280", "--height", "800",
        "--custom-header", f"Host {domain}", "--custom-header-propagation",
        "--run-without-sandbox", url, str(out_path),
    ]
    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd, stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL)
        await asyncio.wait_for(proc.wait(), 45)
    except Exception:
        return None
    if out_path.exists() and out_path.stat().st_size > 0:
        return str(out_path)
    return None


# ---------------------------------------------------------------------------
# Verification pipeline
# ---------------------------------------------------------------------------

# Origin verification targets: standard web ports first, then common alt
# ports where forgotten servers typically answer (8080/8443).
VERIFY_PORTS = [(80, "http"), (443, "https"), (8080, "http"), (8443, "https")]


async def verify_ip(ip: str, domain: str, baseline: PageProbe, deep: bool,
                    shots_dir: Path | None = None, on_step=None,
                    ports: list[tuple[int, str]] | None = None,
                    favicon_hash: int | None = None,
                    shodan_hit: bool = False, historical: bool = False) -> Finding | None:
    """Compare the candidate IP against the live site. Returns a Finding (with
    confidence) or None when the IP clearly does not serve the domain."""
    if not baseline.ok:
        return None

    probe = None
    scheme_used = "http"
    port_used = 80
    for port, scheme in (ports or VERIFY_PORTS):
        if on_step:
            on_step(f"probing {scheme}://{ip}:{port}")
        r = await fetch_at_ip(ip, domain, scheme, port)
        if r.ok:
            probe, scheme_used, port_used = r, scheme, port
            break

    f = Finding(host=domain, ip=ip, shodan_hit=shodan_hit, historical=historical)

    # --- another CDN/WAF in front? then it's not an origin leak --------------
    if probe is not None and probe.cdn and probe.cdn != "Cloudflare":
        f.verdict = "proxied"
        f.cdn = probe.cdn
        f.method = "cdn-headers"
        f.confidence = 0.9
        f.detail = f"answers from behind {probe.cdn} - proxied, not a direct origin"
        f.default_page_served = probe.default_page
        return f

    methods: list[tuple[str, float, str]] = []

    # --- page signal ----------------------------------------------------------
    if probe is not None:
        f.default_page_served = probe.default_page
        f.header_hints = {h: probe.headers[h] for h in HINT_HEADERS
                          if h in probe.headers}
        if baseline.body_hash and probe.body_hash == baseline.body_hash and not probe.default_page:
            methods.append(("page-hash", 0.95, "identical response body served at the IP"))
        elif baseline.title and probe.title and baseline.title.lower() == probe.title.lower():
            if probe.default_page:
                methods.append(("page-title", 0.35, "matching default/placeholder page"))
            else:
                methods.append(("page-title", 0.85, f"same page title: \"{probe.title}\""))
        elif (baseline.status == probe.status and baseline.body_len and probe.body_len
              and abs(baseline.body_len - probe.body_len) / max(baseline.body_len, 1) < 0.05
              and not probe.default_page):
            methods.append(("page-length", 0.55,
                            f"matching status {probe.status} and body length ({probe.body_len}B)"))

    # --- certificate SANs (works even when HTTP says nothing) -----------------
    if on_step:
        on_step("harvesting TLS certificates")
    san_match, sans, san_port, origin_ca = await cert_san_probe(
        ip, domain, extra_port=port_used if scheme_used == "https" else None)
    if sans:
        f.cert_sans = sans[:20]
    if origin_ca:
        f.origin_ca = True
        methods.append(("origin-ca", 0.92,
                        f"Cloudflare Origin CA certificate on :{san_port} - "
                        "origin-only cert served on a public IP"))
    if san_match:
        f.cert_san_match = True
        methods.append(("cert-san", 0.9,
                        f"TLS certificate on :{san_port} names {domain} (SNI probe)"))
    elif sans:
        f.cert_san_match = False

    # --- favicon pivot ---------------------------------------------------------
    if favicon_hash is not None:
        if on_step:
            on_step("comparing favicon")
        base = f"{scheme_used}://{_url_host(ip)}" + (f":{port_used}" if port_used not in (80, 443) else "")
        icon = await fav.fetch_favicon(base, headers={"Host": domain}, verify_tls=False)
        if icon:
            f.favicon_match = (fav.shodan_hash(icon) == favicon_hash)
            if f.favicon_match:
                methods.append(("favicon", 0.75,
                                "identical favicon (same application fingerprint)"))

    # --- deep: JARM + exact certificate match ----------------------------------
    if deep:
        if on_step:
            on_step("fingerprinting TLS")
        dcert, icert = await asyncio.gather(
            _cert_fingerprint(domain), _cert_fingerprint(ip, sni=domain))
        if dcert and icert and dcert == icert:
            f.cert_match = True
            methods.append(("tls-cert", 0.9, "identical TLS certificate at domain and IP"))
        else:
            f.cert_match = False if (dcert and icert) else None

        if on_step:
            on_step("computing JARM")
        jd, jj = await asyncio.gather(jarm_fingerprint(domain), jarm_fingerprint(ip))
        if jd and jj:
            f.jarm_domain, f.jarm_ip = jd, jj
            f.jarm_match = (jd == jj)
            if f.jarm_match:
                methods.append(("jarm", 0.8, "matching JARM TLS fingerprint"))

        if on_step:
            on_step("JA4S + HTTP fingerprints")
        from . import fingerprints as fps
        sd, sj = await asyncio.gather(fps.ja4s(domain), fps.ja4s(ip, sni=domain))
        if sd and sj:
            f.ja4s_domain, f.ja4s_ip = sd, sj
            f.ja4s_match = (sd == sj)
            if f.ja4s_match:
                methods.append(("ja4s", 0.8, "matching JA4S TLS server fingerprint"))
        if probe is not None:
            f.http_fp_ip = fps.http_fingerprint(probe.status, probe.headers)
            base_fp = fps.http_fingerprint(baseline.status, baseline.headers)
            if f.http_fp_ip and base_fp:
                f.http_fp_match = (f.http_fp_ip == base_fp)
        if on_step:
            on_step("grabbing service banners")
        f.banners = await fps.banners(ip)

    if not methods:
        if probe is not None and probe.default_page and baseline.default_page:
            methods.append(("page-default", 0.30,
                            "both sides serve a default/placeholder page"))
        else:
            return None

    best = max(methods, key=lambda m: m[1])
    f.method = best[0]
    f.confidence = round(best[1], 2)
    f.detail = "; ".join(m[2] for m in sorted(methods, key=lambda x: -x[1]))
    if historical:
        f.detail += "; DNS link is historical (passive DNS)"
    if shodan_hit:
        f.detail += "; indexed by Shodan with this domain's cert/favicon"
    f.verdict = "confirmed" if f.confidence >= 0.7 else ("likely" if f.confidence >= 0.45 else "weak")

    # --- deep-only enrichment on exposed servers ------------------------------
    if deep and f.verdict in ("confirmed", "likely"):
        if on_step:
            on_step("checking common ports")
        f.ports_open = await check_ports(ip)
        if on_step:
            on_step("querying Shodan InternetDB")
        f.internetdb = await shodan.internetdb(ip)
        if on_step:
            on_step("capturing screenshot")
        if shots_dir:
            slug = f"{re.sub(r'[^a-z0-9.-]', '_', domain.lower())}__{ip.replace(':', '_')}.png"
            shot = await capture_screenshot(ip, domain, scheme_used, shots_dir / slug)
            f.screenshot = shot.split("/")[-1] if shot else None
            if not shot and not wkhtmltoimage_available():
                f.detail += " (screenshot skipped: wkhtmltoimage not installed)"
    return f
