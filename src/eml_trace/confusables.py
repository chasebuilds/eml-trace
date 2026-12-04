"""Lookalike-domain checks: a small confusables subset, punycode, edit distance.

CONFUSABLES is a hand-picked SUBSET of Unicode TR39 confusables (Cyrillic and
Greek letters that render like Latin ones, plus ASCII digit swaps). It is not
the full table.
"""

from __future__ import annotations

import contextlib
import unicodedata
from dataclasses import dataclass

from .domains import is_under, normalize, org_domain

CONFUSABLES = {
    # Cyrillic
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y",
    "х": "x", "і": "i", "ј": "j", "ѕ": "s", "ԁ": "d", "ӏ": "l",
    "в": "b", "н": "h", "к": "k", "м": "m", "т": "t", "ѵ": "v",
    "ԛ": "q", "ԝ": "w",
    # Greek
    "ο": "o", "α": "a", "ν": "v", "ι": "i", "κ": "k", "τ": "t",
    "ρ": "p", "ε": "e", "υ": "u", "χ": "x",
    # Latin extras
    "ɡ": "g", "ı": "i", "ɩ": "i", "ǀ": "l",
    # ASCII swaps
    "0": "o", "1": "l", "3": "e", "5": "s", "|": "l",
}
MULTI = (("rn", "m"), ("vv", "w"), ("cl", "d"), ("ii", "u"))


def to_unicode(domain: str) -> str:
    out = []
    for label in normalize(domain).split("."):
        if label.startswith("xn--"):
            with contextlib.suppress(Exception):
                label = label[4:].encode("ascii").decode("punycode")
        out.append(label)
    return ".".join(out)


def has_punycode(domain: str) -> bool:
    return any(lbl.startswith("xn--") for lbl in normalize(domain).split("."))


def skeleton(text: str) -> str:
    s = unicodedata.normalize("NFKC", text).lower()
    s = "".join(CONFUSABLES.get(ch, ch) for ch in s)
    for a, b in MULTI:
        s = s.replace(a, b)
    return s


def scripts(text: str) -> set[str]:
    found = set()
    for ch in text:
        if ch.isalpha():
            try:
                found.add(unicodedata.name(ch).split(" ")[0])
            except ValueError:
                found.add("UNKNOWN")
    return found


def osa_distance(a: str, b: str) -> int:
    """Optimal string alignment distance (Levenshtein plus adjacent swaps)."""
    if a == b:
        return 0
    la, lb = len(a), len(b)
    prev2: list[int] = []
    prev = list(range(lb + 1))
    for i in range(1, la + 1):
        cur = [i] + [0] * lb
        for j in range(1, lb + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                cur[j] = min(cur[j], prev2[j - 2] + 1)
        prev2, prev = prev, cur
    return prev[lb]


@dataclass
class Lookalike:
    domain: str
    protected: str
    reasons: list[str]
    distance: int


def check_lookalike(domain: str, protected: list[str]) -> list[Lookalike]:
    d = normalize(domain)
    if not d:
        return []
    uni = to_unicode(d)
    hits = []
    for p in protected:
        p = normalize(p)
        if not p or is_under(d, p):
            continue
        reasons = []
        dist = osa_distance(uni, p)
        if skeleton(uni) == skeleton(p):
            reasons.append("same skeleton after confusable mapping")
        if 0 < dist <= (2 if len(p) >= 8 else 1):
            reasons.append(f"edit distance {dist}")
        org_u, org_p = org_domain(uni), org_domain(p)
        if org_u != org_p:
            dist_org = osa_distance(org_u, org_p)
            if 0 < dist_org <= 1 and f"edit distance {dist}" not in reasons:
                reasons.append(f"organizational domain edit distance {dist_org}")
        if f".{p}." in f".{d}." and not is_under(d, p):
            reasons.append("protected domain embedded as a subdomain label")
        if reasons and has_punycode(d):
            reasons.append("punycode label")
        if reasons and len(scripts(uni)) > 1:
            reasons.append("mixed scripts: " + ", ".join(sorted(scripts(uni))))
        if reasons:
            hits.append(Lookalike(d, p, reasons, dist))
    return hits
