"""Dangling-CNAME / subdomain-takeover detection (v2.5).

A CNAME pointing at a service resource that no longer exists (deleted S3
bucket, unclaimed GitHub Pages site, removed Heroku app, ...) can often be
re-registered by anyone - a different exposure class than an origin leak,
but found by the same candidate pipeline.

We only claim a takeover when the service's own "unclaimed resource" page
answers at the hostname. NXDOMAIN alone is not enough (some services keep
the DNS name but serve an error page; others genuinely drop it).
"""
from __future__ import annotations

import httpx

TIMEOUT = 8.0

# (service, cname suffixes, body markers)
SERVICES = [
    ("GitHub Pages", [".github.io", ".github.map.fastly.net"],
     ["there isn't a github pages site here", "for root", "site not found"]),
    ("Heroku", [".herokuapp.com", ".herokussl.com", ".herokudns.com"],
     ["no such app", "there's nothing here, yet", "heroku | no such app"]),
    ("AWS S3", [".s3.amazonaws.com", ".s3-website", ".s3."],
     ["nosuchbucket", "the specified bucket does not exist"]),
    ("Azure", [".cloudapp.net", ".azurewebsites.net", ".trafficmanager.net",
               ".blob.core.windows.net", ".azureedge.net"],
     ["404 web site not found", "the resource you are looking for has been removed",
      "web app - unavailable", "blobnotfound"]),
    ("Netlify", [".netlify.app", ".netlify.com"],
     ["not found - request id", "netlify - not found"]),
    ("Shopify", [".myshopify.com"],
     ["sorry, this shop is currently unavailable", "only one step left"]),
    ("Tumblr", [".tumblr.com"],
     ["whatever you were looking for doesn't currently exist at this address"]),
    ("WordPress", [".wordpress.com"],
     ["do you want to register", "doesn't exist"]),
    ("Zendesk", [".zendesk.com"],
     ["help center closed", "this help center no longer exists"]),
    ("Fastly", [".fastly.net", ".global.ssl.fastly.net"],
     ["fastly error: unknown domain", "unknown domain"]),
    ("Pantheon", [".pantheonsite.io", ".pantheon.io"],
     ["the gods are wise", "404 error unknown site"]),
    ("Ghost", [".ghost.io"],
     ["the thing you were looking for is no longer here", "domain error"]),
    ("Readme.io", [".readme.io", ".readmessl.com"],
     ["project doesnt exist", "project doesn't exist"]),
    ("Bitbucket", [".bitbucket.io"],
     ["repository not found"]),
    ("Tilda", [".tilda.ws"],
     ["please renew your subscription", "domain has been assigned"]),
    ("Webflow", [".webflow.io", ".proxy.webflow.com"],
     ["the page you are looking for doesn't exist", "site is not published"]),
    ("Unbounce", [".unbouncepages.com"],
     ["the requested url was not found", "page not found"]),
    ("HelpScout", [".helpscoutdocs.com"],
     ["no settings were found for this help center"]),
    ("Surge", [".surge.sh"],
     ["project not found"]),
    ("Fly.io", [".fly.dev"],
     ["404 not found", "no app configured"]),
    ("Render", [".onrender.com"],
     ["not found", "this service is not available"]),
    ("Vercel", [".vercel.app", ".now.sh"],
     ["deployment_not_found", "the deployment could not be found"]),
    ("Cargo", [".cargocollective.com"],
     ["404 not found", "if you're moving your domain"]),
]


def service_for_chain(chain: list[str]) -> tuple[str, list[str]] | None:
    """Does the CNAME chain end at a takeover-prone service?"""
    if not chain or len(chain) < 2:
        return None
    target = chain[-1].lower()
    for name, suffixes, markers in SERVICES:
        if any(target.endswith(s) for s in suffixes):
            return name, markers
    return None


async def check_takeover(host: str, chain: list[str]) -> dict | None:
    """Fetch the hostname (DNS follows the CNAME) and look for the service's
    unclaimed-resource page. Returns {"service", "evidence", "target"}."""
    svc = service_for_chain(chain)
    if not svc:
        return None
    name, markers = svc
    for scheme in ("https", "http"):
        try:
            async with httpx.AsyncClient(timeout=TIMEOUT, follow_redirects=True,
                                         verify=False) as c:
                r = await c.get(f"{scheme}://{host}/")
            body = (r.text or "")[:6000].lower()
            for m in markers:
                if m in body:
                    return {"service": name, "evidence": m,
                            "target": chain[-1], "status": r.status_code}
        except Exception:
            continue
    return None
