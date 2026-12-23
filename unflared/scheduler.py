"""Scheduled re-scans + alerting (v2.5).

Schedules live in schedules.json inside the data dir and are executed by a
loop inside the dashboard server (the CLI can also manage and force-run
them). Alerts fire on *new* exposures or a score increase and are delivered
to a generic webhook, a Slack incoming webhook, or a Discord webhook - the
payload shape is auto-detected from the URL.

Spec syntax (CLI --schedule-add):
    name=nightly;domains=example.com,foo.net;every=6h;deep;webhook=https://...
    domains=example.com;daily=03:30
    domains=example.com;weekly=mon@09:00
"""
from __future__ import annotations

import asyncio
import json
import os
import re
import time
import uuid
from pathlib import Path

import httpx

_FILE = "schedules.json"
_ALERTS = "alerts.json"
WEEKDAYS = {"mon": 0, "tue": 1, "wed": 2, "thu": 3, "fri": 4, "sat": 5, "sun": 6}


def _path(data_dir: Path | None, name: str = _FILE) -> Path:
    dd = Path(data_dir or os.environ.get("UNFLARED_DATA",
                                       "~/.local/share/unflared-v2")).expanduser()
    return dd / name


def load(data_dir: Path | None = None) -> list[dict]:
    try:
        return json.loads(_path(data_dir).read_text()).get("schedules") or []
    except Exception:
        return []


def _save(scheds: list[dict], data_dir: Path | None = None) -> None:
    p = _path(data_dir)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps({"schedules": scheds}, indent=1))


def _parse_every(s: str) -> int:
    m = re.fullmatch(r"(\d+)\s*([smhd])", s.strip().lower())
    if not m:
        raise ValueError(f"bad duration {s!r} (use 30m / 6h / 2d)")
    n, unit = int(m.group(1)), m.group(2)
    return n * {"s": 1, "m": 60, "h": 3600, "d": 86400}[unit]


def _next_daily(at: str, weekday: int | None, now: float) -> float:
    hh, mm = (int(x) for x in at.split(":"))
    lt = time.localtime(now)
    candidate = time.mktime((lt.tm_year, lt.tm_mon, lt.tm_mday, hh, mm, 0,
                             lt.tm_wday, lt.tm_yday, -1))
    if candidate <= now:
        candidate += 86400
    if weekday is not None:
        while time.localtime(candidate).tm_wday != weekday:
            candidate += 86400
    return candidate


def compute_next(s: dict, now: float | None = None) -> float:
    now = now or time.time()
    if s["mode"] == "every":
        return now + s["every_s"]
    return _next_daily(s["at"], s.get("weekday"), now)


def parse_spec(spec: str) -> dict:
    s: dict = {"id": uuid.uuid4().hex[:8], "name": "", "domains": [],
               "mode": "every", "every_s": 86400, "at": "03:00",
               "weekday": None, "deep": False, "webhook": "", "enabled": True}
    for tok in spec.split(";"):
        tok = tok.strip()
        if not tok:
            continue
        if tok == "deep":
            s["deep"] = True
            continue
        if "=" not in tok:
            raise ValueError(f"bad spec token {tok!r}")
        k, v = tok.split("=", 1)
        k, v = k.strip().lower(), v.strip()
        if k == "name":
            s["name"] = v
        elif k == "domains":
            s["domains"] = [d.strip().lower() for d in v.split(",") if d.strip()]
        elif k == "every":
            s["mode"], s["every_s"] = "every", _parse_every(v)
        elif k == "daily":
            s["mode"], s["at"] = "daily", v
        elif k == "weekly":
            day, at = v.replace("@", " ").split()
            s["mode"], s["at"] = "weekly", at
            s["weekday"] = WEEKDAYS[day[:3].lower()]
        elif k == "webhook":
            s["webhook"] = v
        elif k == "enabled":
            s["enabled"] = v.lower() not in ("0", "false", "no")
        else:
            raise ValueError(f"unknown spec key {k!r}")
    if not s["domains"]:
        raise ValueError("spec needs domains=...")
    if not s["name"]:
        s["name"] = ",".join(s["domains"])[:40]
    s["next_run"] = compute_next(s)
    s["last_run"] = None
    s["last_score"] = None
    return s


def add(spec: str, data_dir: Path | None = None) -> dict:
    s = parse_spec(spec)
    scheds = load(data_dir)
    scheds.append(s)
    _save(scheds, data_dir)
    return s


def remove(sid: str, data_dir: Path | None = None) -> bool:
    scheds = load(data_dir)
    left = [s for s in scheds if s["id"] != sid]
    _save(left, data_dir)
    return len(left) != len(scheds)


def get(sid: str, data_dir: Path | None = None) -> dict | None:
    return next((s for s in load(data_dir) if s["id"] == sid), None)


def due(now: float | None = None, data_dir: Path | None = None) -> list[dict]:
    now = now or time.time()
    return [s for s in load(data_dir) if s.get("enabled", True)
            and (s.get("next_run") or 0) <= now]


def mark_run(sid: str, score, data_dir: Path | None = None) -> None:
    scheds = load(data_dir)
    for s in scheds:
        if s["id"] == sid:
            s["last_run"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
            s["last_score"] = score
            s["next_run"] = compute_next(s)
    _save(scheds, data_dir)


# ---------------------------------------------------------------------------
# alerts
# ---------------------------------------------------------------------------

def should_alert(summary: dict) -> bool:
    if summary.get("verdict") == "error":
        return False
    if any(c.startswith("+ new") for c in summary.get("changes") or []):
        return True
    prev = summary.get("previous_score")
    score = summary.get("score")
    return prev is not None and score is not None and score > prev


def alert_text(summary: dict) -> str:
    new = [c for c in summary.get("changes") or [] if c.startswith("+ new")]
    lines = [f"Unflared: {summary['domain']} -> {summary.get('verdict')} "
             f"(score {summary.get('score')}/100)"]
    lines += [f"  {c}" for c in new[:8]]
    if not new:
        lines.append(f"  score rose from {summary.get('previous_score')}")
    return "\n".join(lines)


async def send_alert(summary: dict, webhook: str) -> bool:
    if not webhook:
        return False
    text = alert_text(summary)
    if "hooks.slack.com" in webhook:
        payload = {"text": text}
    elif "discord.com/api/webhooks" in webhook or "discordapp.com/api/webhooks" in webhook:
        payload = {"content": text}
    else:
        payload = {"source": "unflared-v2", "domain": summary.get("domain"),
                   "verdict": summary.get("verdict"), "score": summary.get("score"),
                   "changes": summary.get("changes") or [],
                   "timestamp": summary.get("timestamp"), "text": text}
    try:
        async with httpx.AsyncClient(timeout=15) as c:
            r = await c.post(webhook, json=payload)
        return r.status_code < 300
    except Exception:
        return False


def log_alert(entry: dict, data_dir: Path | None = None) -> None:
    p = _path(data_dir, _ALERTS)
    try:
        rows = json.loads(p.read_text())
    except Exception:
        rows = []
    rows.insert(0, entry)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(rows[:100], indent=1))


def alerts(data_dir: Path | None = None) -> list[dict]:
    try:
        return json.loads(_path(data_dir, _ALERTS).read_text())
    except Exception:
        return []


# ---------------------------------------------------------------------------
# runner
# ---------------------------------------------------------------------------

async def run_schedule(s: dict, data_dir: Path | None = None,
                       on_event=None) -> list[dict]:
    from .engine import scan_domain
    summaries = []
    for d in s["domains"]:
        summary = await scan_domain(d, deep=s.get("deep", False),
                                    on_event=on_event, data_dir=data_dir)
        summaries.append(summary)
        if s.get("webhook") and should_alert(summary):
            ok = await send_alert(summary, s["webhook"])
            log_alert({"ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
                       "schedule": s["id"], "domain": d,
                       "score": summary.get("score"),
                       "verdict": summary.get("verdict"),
                       "text": alert_text(summary), "delivered": ok}, data_dir)
    mark_run(s["id"], summaries[-1].get("score") if summaries else None, data_dir)
    return summaries


async def loop(data_dir: Path | None = None, interval: float = 20.0) -> None:
    """Background scheduler: check for due schedules every `interval` s."""
    while True:
        await asyncio.sleep(interval)
        for s in due(data_dir=data_dir):
            try:
                await run_schedule(s, data_dir)
            except Exception:
                mark_run(s["id"], None, data_dir)   # never spin on a broken schedule
