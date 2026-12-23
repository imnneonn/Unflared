"""Exposure scoring (v2).

Every scan rolls up into a single 0-100 score, weighted by severity and
confidence, so it can be watched over time instead of just read as a list.

Weights (per finding):
  confirmed exposure   base 32  x confidence (0.30-0.95)
  likely exposure      base 18  x confidence
  weak signal          base  7  x confidence
  proxied (other CDN)  base  0  - informational, not a leak
  + JARM match bonus            +6
  + identical cert bonus        +4
  + cert SAN match bonus        +3
  + favicon match bonus         +3
  + Shodan-indexed bonus        +2 (independent third-party confirmation)
  + open sensitive ports        +2 each, capped +8
  - historical-only DNS link    x0.8 (the A record may be long gone)
Wildcard DNS detected subtracts 12 overall (any candidate could be a lie)
but never takes the score below the sum of individual finding weights.
A hard cap of 100 applies.
"""
from __future__ import annotations

SENSITIVE_PORTS = {21, 22, 25, 465, 587, 1433, 3306, 3389, 5432, 6379, 9200}

BASE = {"confirmed": 32.0, "likely": 18.0, "weak": 7.0, "proxied": 0.0}
TAKEOVER_BASE = 30.0


def finding_weight(f: dict) -> float:
    verdict = f.get("verdict", "weak")
    if verdict == "proxied" or f.get("suppressed"):
        return 0.0
    conf = float(f.get("confidence", 0.0))
    if f.get("kind") == "takeover":
        return round(TAKEOVER_BASE * conf, 1)
    w = BASE.get(verdict, 7.0) * conf
    if f.get("jarm_match"):
        w += 6
    if f.get("ja4s_match"):
        w += 4
    if f.get("cert_match"):
        w += 4
    if f.get("origin_ca"):
        w += 4
    if f.get("cert_san_match"):
        w += 3
    if f.get("favicon_match"):
        w += 3
    if f.get("shodan_hit"):
        w += 2
    ports = [p for p in (f.get("ports_open") or []) if p in SENSITIVE_PORTS]
    w += min(8, 2 * len(ports))
    if f.get("historical"):
        w *= 0.8
    return round(w, 1)


def score_domain(findings: list[dict], wildcard: bool) -> dict:
    raw = sum(finding_weight(f) for f in findings)
    if wildcard:
        raw = max(0.0, raw - 12)
    score = min(100, round(raw))
    exposure = [f for f in findings
                if f.get("verdict") != "proxied" and not f.get("suppressed")]
    if exposure:
        worst = max(f.get("verdict") for f in exposure)
        verdict = {"confirmed": "exposed", "likely": "exposed", "weak": "suspicious"}[worst]
    elif findings:
        verdict = "clear"      # only other-CDN findings: proxied, not exposed
    else:
        verdict = "clear"
    return {"score": score, "verdict": verdict}


def band(score: int) -> str:
    """UI band: controls the gauge color shift cyan -> orange -> red."""
    if score < 25:
        return "clear"      # cyan
    if score < 60:
        return "moderate"   # orange
    return "critical"       # red
