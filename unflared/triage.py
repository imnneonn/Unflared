"""Triage & allowlists (v2.5).

Per-domain persisted state:
  allow_ips / allow_hosts  - expected origins / accepted infrastructure;
                             matching findings are suppressed in scoring
  marks                    - finding key -> {state: fp|accepted|fixed, note, ts}

Suppressed findings stay visible in the UI (greyed, tagged) so nothing is
silently hidden - they just stop counting towards the exposure score.
"""
from __future__ import annotations

import json
import os
import time
from pathlib import Path

_FILE = "triage.json"
STATES = ("fp", "accepted", "fixed")


def _path(data_dir: Path | None) -> Path:
    dd = Path(data_dir or os.environ.get("UNFLARED_DATA",
                                       "~/.local/share/unflared-v2")).expanduser()
    return dd / _FILE


def load(data_dir: Path | None = None) -> dict:
    try:
        return json.loads(_path(data_dir).read_text())
    except Exception:
        return {}


def _save(all_: dict, data_dir: Path | None) -> None:
    p = _path(data_dir)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(all_, indent=1))


def for_domain(domain: str, data_dir: Path | None = None) -> dict:
    return load(data_dir).get(domain) or {"allow_ips": [], "allow_hosts": [],
                                          "marks": {}}


def key_of(f: dict) -> str:
    return f"{(f.get('host') or '').lower()}|{f.get('ip') or ''}|{f.get('method') or ''}"


def set_mark(domain: str, key: str, state: str | None, note: str = "",
             data_dir: Path | None = None) -> dict:
    all_ = load(data_dir)
    d = all_.setdefault(domain, {"allow_ips": [], "allow_hosts": [], "marks": {}})
    if state is None:
        d["marks"].pop(key, None)
    else:
        if state not in STATES:
            raise ValueError(f"unknown triage state {state!r}")
        d["marks"][key] = {"state": state, "note": note,
                           "ts": time.strftime("%Y-%m-%dT%H:%M:%S%z")}
    _save(all_, data_dir)
    return d


def set_allow(domain: str, kind: str, value: str, add: bool = True,
              data_dir: Path | None = None) -> dict:
    if kind not in ("ip", "host"):
        raise ValueError("kind must be ip or host")
    all_ = load(data_dir)
    d = all_.setdefault(domain, {"allow_ips": [], "allow_hosts": [], "marks": {}})
    field = "allow_ips" if kind == "ip" else "allow_hosts"
    value = value.strip().lower()
    if add:
        if value and value not in d[field]:
            d[field].append(value)
    else:
        d[field] = [v for v in d[field] if v != value]
    _save(all_, data_dir)
    return d


def apply(domain: str, findings: list[dict], data_dir: Path | None = None) -> int:
    """Tag findings with triage state / suppressed flag. Returns count."""
    d = for_domain(domain, data_dir)
    n = 0
    for f in findings:
        mark = d["marks"].get(key_of(f))
        allowed = (f.get("ip") or "").lower() in d["allow_ips"] or \
                  (f.get("host") or "").lower() in d["allow_hosts"]
        if mark:
            f["triage"] = mark["state"]
            f["triage_note"] = mark.get("note") or ""
        elif allowed:
            f["triage"] = "accepted"
        else:
            f.pop("triage", None)
            f.pop("triage_note", None)
        if f.get("triage") in STATES:
            f["suppressed"] = True
            n += 1
        else:
            f["suppressed"] = False
    return n
