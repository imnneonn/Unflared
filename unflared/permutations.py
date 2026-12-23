"""Permutation scanning (v2.5, altdns-style).

Mutate *discovered, resolving* subdomains instead of guessing blindly:
dash/dot swaps, environment prefixes/suffixes and small numeric fleets.
Bounded so a big zone can't explode the candidate set.
"""
from __future__ import annotations

WORDS = ["dev", "staging", "stage", "prod", "test", "internal", "old",
         "new", "v2", "uat", "qa", "pre"]


def permute(hosts: list[str], domain: str, cap: int = 300) -> list[str]:
    out: set[str] = set()
    suffix = "." + domain
    for h in hosts:
        h = h.lower()
        if not h.endswith(suffix):
            continue
        label = h[: -len(suffix)]
        if not label or "." in label and label.count(".") > 2:
            continue
        base = label.replace(".", "-")
        variants = {
            base.replace("-", "."),                 # dash -> dot
            base.replace(".", "-"),                 # dot  -> dash
        }
        for w in WORDS:
            variants.add(f"{w}-{base}")
            variants.add(f"{base}-{w}")
            variants.add(f"{w}.{base}")
            variants.add(f"{base}.{w}")
        for n in (1, 2, 3):
            variants.add(f"{base}{n}")
            variants.add(f"{base}-{n}")
        for v in variants:
            v = v.strip(".-")
            if v and v != label and len(v) < 60:
                out.add(v + suffix)
        if len(out) >= cap:
            break
    return sorted(out)[:cap]
