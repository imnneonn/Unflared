"""Offline smoke tests - no network, no keys, no personal state.

Run: pytest -q
"""
from __future__ import annotations

import asyncio
import base64
import time

import pytest

from unflared import (candidates, cdn, dnsutils, favicon, fingerprints,
                      history, mining, permutations, reports, scheduler,
                      score, takeover, triage)


def test_favicon_hash_matches_shodan_reference():
    # known vector validated against the C mmh3 package
    assert favicon.shodan_hash(b"x") == 676258529


def test_favicon_hash_matches_mmh3_package():
    mmh3 = pytest.importorskip("mmh3")
    for data in (b"", b"x", b"\x00\x01\x02" * 40, bytes(range(256))):
        b64 = base64.encodebytes(data)
        assert favicon.shodan_hash(data) == mmh3.hash(b64)


def test_cdn_header_fingerprinting():
    assert cdn.classify_headers({"x-amz-cf-id": "abc", "server": "CloudFront"})
    assert cdn.classify_headers({"cf-ray": "abc"}) == "Cloudflare"
    assert cdn.classify_headers({"server": "nginx"}) is None


def test_cdn_chain_fingerprinting():
    assert cdn.classify_chain(["a.example.com", "d123.cloudfront.net"])
    assert cdn.classify_chain(["a.example.com", "origin.example.com"]) is None


def test_takeover_service_matching():
    svc = takeover.service_for_chain(["x.example.com", "foo.github.io"])
    assert svc and svc[0] == "GitHub Pages"
    assert takeover.service_for_chain(["x.example.com", "y.example.com"]) is None
    assert takeover.service_for_chain(["x.example.com"]) is None


def test_permutations_bounded_and_under_domain():
    out = permutations.permute(["dev-api.example.com", "www.example.com"],
                               "example.com", cap=50)
    assert 0 < len(out) <= 50
    assert all(h.endswith(".example.com") for h in out)
    assert "dev-api.example.com" not in out


def test_mining_extracts_hosts_and_ips():
    html = ('<script src="/static/app.js"></script>'
            '<a href="https://staging.example.com/x">s</a>'
            'connect to 203.0.113.7:8080 and "api.example.com"')
    hosts, ips = mining._extract(html, "example.com")
    assert "staging.example.com" in hosts and "api.example.com" in hosts
    assert "203.0.113.7" in ips


def test_normalize_and_batch_parsing():
    assert candidates.normalize_domain("WWW.Example.com/path?q=1") == "example.com"
    assert candidates.normalize_domain("not a domain") is None
    text = "# comment\nexample.com\nexample.com\nfoo.net\n\n"
    assert candidates.parse_batch_text(text) == ["example.com", "foo.net"]


def test_resolution_all_ips():
    r = dnsutils.Resolution(host="h", ips=["1.2.3.4"], ips6=["::1"])
    assert r.all_ips == ["1.2.3.4", "::1"] and r.resolved


def test_score_weights():
    proxied = {"verdict": "proxied", "confidence": 0.9}
    assert score.finding_weight(proxied) == 0.0
    suppressed = {"verdict": "confirmed", "confidence": 0.95, "suppressed": True}
    assert score.finding_weight(suppressed) == 0.0
    tk = {"verdict": "confirmed", "confidence": 0.9, "kind": "takeover"}
    assert score.finding_weight(tk) == 27.0
    f = {"verdict": "confirmed", "confidence": 0.95, "method": "page-hash",
         "origin_ca": True}
    assert score.finding_weight(f) > 32 * 0.95
    assert score.score_domain([proxied], False)["verdict"] == "clear"
    assert score.score_domain([f], False)["verdict"] == "exposed"


def test_triage_suppression(tmp_path):
    f = {"host": "dev.example.com", "ip": "203.0.113.9",
         "verdict": "confirmed", "confidence": 0.95, "method": "page-hash"}
    triage.set_allow("example.com", "ip", "203.0.113.9", data_dir=tmp_path)
    assert triage.apply("example.com", [f], data_dir=tmp_path) == 1
    assert f["suppressed"] is True
    assert score.score_domain([f], False)["score"] == 0
    triage.set_allow("example.com", "ip", "203.0.113.9", add=False, data_dir=tmp_path)
    assert triage.apply("example.com", [f], data_dir=tmp_path) == 0


def test_triage_marks(tmp_path):
    f = {"host": "a.example.com", "ip": "203.0.113.1", "method": "cert-san",
         "verdict": "confirmed", "confidence": 0.9}
    key = triage.key_of(f)
    triage.set_mark("example.com", key, "fp", note="test", data_dir=tmp_path)
    assert triage.apply("example.com", [f], data_dir=tmp_path) == 1
    assert f["triage"] == "fp"
    triage.set_mark("example.com", key, None, data_dir=tmp_path)
    assert triage.apply("example.com", [f], data_dir=tmp_path) == 0
    with pytest.raises(ValueError):
        triage.set_mark("example.com", key, "bogus", data_dir=tmp_path)


def test_scheduler_specs():
    s = scheduler.parse_spec("name=n;domains=a.com,b.com;every=6h;deep")
    assert s["every_s"] == 21600 and s["deep"] and s["domains"] == ["a.com", "b.com"]
    assert s["next_run"] > time.time()
    d = scheduler.parse_spec("domains=a.com;daily=03:30")
    assert d["mode"] == "daily"
    w = scheduler.parse_spec("domains=a.com;weekly=mon@09:00")
    assert w["weekday"] == 0
    with pytest.raises(ValueError):
        scheduler.parse_spec("every=6h")          # no domains
    with pytest.raises(ValueError):
        scheduler.parse_spec("domains=a.com;every=6 fortnights")


def test_scheduler_alert_logic():
    assert scheduler.should_alert({"changes": ["+ new exposure: x (1.2.3.4)"],
                                   "score": 30, "previous_score": 0})
    assert scheduler.should_alert({"changes": [], "score": 40, "previous_score": 10})
    assert not scheduler.should_alert({"changes": [], "score": 10, "previous_score": 40})
    assert not scheduler.should_alert({"verdict": "error"})


def test_reports_contain_remediation():
    s = {"domain": "example.com", "score": 30, "verdict": "exposed",
         "timestamp": "t", "duration_s": 1, "deep": False,
         "techniques": ["crt.sh"], "changes": [],
         "findings": [{"host": "dev.example.com", "ip": "203.0.113.9",
                       "verdict": "confirmed", "confidence": 0.95,
                       "method": "page-hash", "detail": "d"}],
         "hostinfo": {}}
    md, html = reports.render_md(s), reports.render_html(s)
    assert "example.com" in md and "fix:" in md
    assert "Cloudflare" in html and "203.0.113.9" in html
    tk = dict(s, findings=[dict(s["findings"][0], kind="takeover",
                                method="dangling-cname")])
    assert "dangling CNAME" in reports.render_md(tk)


def test_http_fingerprint_stable():
    h = {"server": "nginx", "content-type": "text/html", "date": "x"}
    a = fingerprints.http_fingerprint(200, h)
    b = fingerprints.http_fingerprint(200, dict(h))
    assert a == b and a.startswith("200_")
    assert fingerprints._parse_server_hello(b"\x16\x03\x03\x00\x00") is None


def test_history_timeline_and_index(tmp_path):
    s = {"domain": "example.com", "timestamp": "2026-01-01T00:00:00+0000",
         "score": 0, "verdict": "clear", "wildcard": False,
         "candidates_checked": 10, "findings": []}
    history.record("example.com", s, tmp_path)
    history.record("example.com", dict(s, timestamp="2026-01-02T00:00:00+0000"),
                   tmp_path)
    tl = history.timeline("example.com", tmp_path)
    assert len(tl) == 2
    idx = history.scan_index(tmp_path)
    assert idx[0]["domain"] == "example.com"


def test_packaged_dashboard_present():
    from unflared import server
    assert (server.DASHBOARD_DIR / "index.html").exists()
    assert (server.DASHBOARD_DIR / "app.js").exists()
    assert (server.DASHBOARD_DIR / "style.css").exists()


def test_cancel_is_prompt(monkeypatch):
    from unflared import engine

    async def fake_scan(domain_raw, **kw):
        await asyncio.sleep(30)

    monkeypatch.setattr(engine, "_scan_domain", fake_scan)

    async def run():
        cancel = engine._Cancel()
        asyncio.get_running_loop().call_later(0.05, cancel.cancel)
        t0 = time.monotonic()
        with pytest.raises(engine.ScanCancelled):
            await engine.scan_domain("example.com", cancel=cancel)
        return time.monotonic() - t0

    assert asyncio.run(run()) < 1.0


def test_cancel_unwraps_exception_group(monkeypatch):
    from unflared import engine

    async def fake_scan(domain_raw, **kw):
        raise ExceptionGroup("tg", [engine.ScanCancelled()])

    monkeypatch.setattr(engine, "_scan_domain", fake_scan)
    with pytest.raises(engine.ScanCancelled):
        asyncio.run(engine.scan_domain("example.com"))


def test_batch_cancel_propagates(monkeypatch):
    from unflared import engine

    async def fake_scan(d, **kw):
        raise engine.ScanCancelled()

    monkeypatch.setattr(engine, "scan_domain", fake_scan)
    events = []
    with pytest.raises(engine.ScanCancelled):
        asyncio.run(engine.run_batch(["a.example", "b.example"],
                                     on_event=events.append))
    assert any(e.get("state") == "cancelled" for e in events)
    assert not any(e.get("domain") == "b.example" for e in events)
