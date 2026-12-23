"""Scan history: remembers the last scan per domain and reports what changed.

Stored as one JSON file in the data directory. Findings are keyed by
"host|ip" so a finding reappearing counts as known, while anything new gets
"new": true attached for the dashboard's pulsing badge.
"""
from __future__ import annotations

import json
import os
import time
from pathlib import Path

_FILE = "history.json"


def _path(data_dir: Path | None) -> Path:
    dd = Path(data_dir or os.environ.get("UNFLARED_DATA", "~/.local/share/unflared-v2")).expanduser()
    return dd / _FILE


def load(data_dir: Path | None = None) -> dict:
    p = _path(data_dir)
    try:
        return json.loads(p.read_text())
    except Exception:
        return {}


def _save(hist: dict, data_dir: Path | None) -> None:
    p = _path(data_dir)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(hist, indent=1))


def _key(f: dict) -> str:
    return f"{(f.get('host') or '').lower()}|{f.get('ip') or ''}"


def diff_and_tag(domain: str, findings: list[dict], data_dir: Path | None = None) -> dict:
    """Tag each finding with new/changed flags against the previous scan and
    return a human-readable change summary."""
    hist = load(data_dir)
    prev = (hist.get(domain) or {})
    prev_map = {_key(f): f for f in (prev.get("findings") or [])}

    changes = []
    for f in findings:
        k = _key(f)
        old = prev_map.get(k)
        f["new"] = old is None
        if old is None:
            changes.append(f"+ new exposure: {f.get('host')} ({f.get('ip')})")
        elif old.get("verdict") != f.get("verdict"):
            changes.append(f"~ {f.get('host')} ({f.get('ip')}): "
                           f"{old.get('verdict')} -> {f.get('verdict')}")
        elif old.get("confidence") != f.get("confidence"):
            changes.append(f"~ {f.get('host')} ({f.get('ip')}): confidence "
                           f"{old.get('confidence')} -> {f.get('confidence')}")
    gone = [k for k in prev_map if k not in {_key(f) for f in findings}]
    for k in gone:
        host, ip = k.split("|", 1)
        changes.append(f"- resolved: {host} ({ip}) no longer exposed")

    return {"changes": changes, "previous_score": prev.get("score"),
            "previous_scan": prev.get("timestamp")}


def record(domain: str, summary: dict, data_dir: Path | None = None) -> None:
    hist = load(data_dir)
    hist[domain] = {
        "timestamp": summary.get("timestamp") or time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "score": summary.get("score"),
        "verdict": summary.get("verdict"),
        "wildcard": summary.get("wildcard"),
        "findings": summary.get("findings") or [],
        "candidates_checked": summary.get("candidates_checked"),
        "summary": summary,
    }
    _save(hist, data_dir)
    _append_timeline(domain, summary, data_dir)


_TL = "timeline.json"
_TL_CAP = 60


def _tl_path(data_dir: Path | None) -> Path:
    dd = Path(data_dir or os.environ.get("UNFLARED_DATA", "~/.local/share/unflared-v2")).expanduser()
    return dd / _TL


def _append_timeline(domain: str, summary: dict, data_dir: Path | None) -> None:
    p = _tl_path(data_dir)
    try:
        tl = json.loads(p.read_text())
    except Exception:
        tl = {}
    entries = tl.get(domain) or []
    entries.append({
        "timestamp": summary.get("timestamp"),
        "score": summary.get("score"),
        "verdict": summary.get("verdict"),
        "candidates_checked": summary.get("candidates_checked"),
        "findings": [{k: f.get(k) for k in
                      ("host", "ip", "verdict", "confidence", "method", "kind")}
                     for f in summary.get("findings") or []],
    })
    tl[domain] = entries[-_TL_CAP:]
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(tl, indent=1))


def timeline(domain: str, data_dir: Path | None = None) -> list[dict]:
    try:
        return (json.loads(_tl_path(data_dir).read_text()).get(domain) or [])
    except Exception:
        return []


def scan_index(data_dir: Path | None = None) -> list[dict]:
    """Every domain we have history for, newest first - the saved-scan browser."""
    hist = load(data_dir)
    rows = [{"domain": d, "timestamp": v.get("timestamp"), "score": v.get("score"),
             "verdict": v.get("verdict"),
             "n_findings": len(v.get("findings") or [])}
            for d, v in hist.items()]
    return sorted(rows, key=lambda r: r["timestamp"] or "", reverse=True)


def get(domain: str, data_dir: Path | None = None) -> dict:
    return (load(data_dir).get(domain) or {})
