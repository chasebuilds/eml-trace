"""Readers for Authentication-Results (RFC 8601), ARC (RFC 8617) and Received-SPF.

These headers report what an upstream server decided. eml-trace cannot redo
the SPF check (that needs DNS), so the SPF result always comes from here.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .parse import ParsedMessage


def split_comments(s: str) -> tuple[str, list[str]]:
    """Remove (comments) outside quoted strings; return (text, comments)."""
    out, comments, buf = [], [], []
    depth, quoted, i = 0, False, 0
    while i < len(s):
        ch = s[i]
        if ch == "\\" and i + 1 < len(s):
            (buf if depth else out).append(s[i:i + 2])
            i += 2
            continue
        if ch == '"' and not depth:
            quoted = not quoted
            out.append(ch)
        elif ch == "(" and not quoted:
            if depth:
                buf.append(ch)
            depth += 1
        elif ch == ")" and not quoted and depth:
            depth -= 1
            if depth:
                buf.append(ch)
            else:
                comments.append("".join(buf).strip())
                buf = []
                out.append(" ")
        elif depth:
            buf.append(ch)
        else:
            out.append(ch)
        i += 1
    return "".join(out), comments


def split_top(s: str, sep: str = ";") -> list[str]:
    parts, buf, quoted = [], [], False
    for ch in s:
        if ch == '"':
            quoted = not quoted
        if ch == sep and not quoted:
            parts.append("".join(buf))
            buf = []
        else:
            buf.append(ch)
    parts.append("".join(buf))
    return parts


_KV = re.compile(r'([A-Za-z0-9_.-]+)\s*=\s*("(?:[^"\\]|\\.)*"|[^\s;]+)')


@dataclass
class AuthResult:
    method: str
    result: str
    reason: str = ""
    props: dict[str, str] = field(default_factory=dict)
    comment: str = ""

    def to_dict(self) -> dict:
        return {"method": self.method, "result": self.result, "reason": self.reason,
                "props": dict(sorted(self.props.items())), "comment": self.comment}


@dataclass
class AuthResults:
    authserv_id: str
    results: list[AuthResult]
    line: int = 0
    instance: int | None = None  # ARC instance for ARC-Authentication-Results

    def find(self, method: str) -> list[AuthResult]:
        return [r for r in self.results if r.method == method]

    def to_dict(self) -> dict:
        return {"authserv_id": self.authserv_id, "line": self.line, "instance": self.instance,
                "results": [r.to_dict() for r in self.results]}


def parse_auth_results(value: str, line: int = 0) -> AuthResults:
    parts = split_top(value)
    head, _ = split_comments(parts[0])
    authserv = head.strip().split()[0] if head.strip() else ""
    results = []
    for part in parts[1:]:
        text, comments = split_comments(part)
        text = text.strip()
        if not text or text.lower() == "none":
            continue
        pairs = _KV.findall(text)
        if not pairs:
            continue
        method, result = pairs[0]
        res = AuthResult(method.split("/")[0].lower(), result.strip('"').lower(),
                         comment="; ".join(comments))
        for k, v in pairs[1:]:
            v = v.strip('"')
            if k.lower() == "reason":
                res.reason = v
            else:
                res.props[k.lower()] = v
        for c in comments:
            for k, v in _KV.findall(c):
                res.props.setdefault("policy." + k.lower() if k.lower() in ("p", "sp", "dis", "pct") else
                                     "comment." + k.lower(), v.strip('"'))
        results.append(res)
    return AuthResults(authserv, results, line)


@dataclass
class ReceivedSPF:
    result: str
    comment: str
    props: dict[str, str]
    line: int = 0

    def to_dict(self) -> dict:
        return {"result": self.result, "comment": self.comment, "props": dict(sorted(self.props.items())),
                "line": self.line}


def parse_received_spf(value: str, line: int = 0) -> ReceivedSPF:
    text, comments = split_comments(value)
    words = text.strip().split(None, 1)
    result = words[0].lower() if words else ""
    props = {k.lower(): v.strip('"') for k, v in _KV.findall(words[1] if len(words) > 1 else "")}
    return ReceivedSPF(result, "; ".join(comments), props, line)


def parse_tag_list(value: str) -> dict[str, str]:
    """RFC 6376 tag-list. Whitespace inside b=, bh= and p= values is removed."""
    tags: dict[str, str] = {}
    for part in value.split(";"):
        if "=" not in part:
            continue
        k, v = part.split("=", 1)
        k = k.strip().lower()
        v = re.sub(r"\s+", "", v) if k in ("b", "bh", "p") else re.sub(r"\s+", " ", v).strip()
        if k and k not in tags:
            tags[k] = v
    return tags


@dataclass
class ArcSet:
    instance: int
    seal: dict[str, str] | None = None
    ams: dict[str, str] | None = None
    aar: AuthResults | None = None

    def to_dict(self) -> dict:
        return {
            "instance": self.instance,
            "seal": {k: v for k, v in sorted((self.seal or {}).items()) if k != "b"},
            "ams_domain": (self.ams or {}).get("d"),
            "aar": self.aar.to_dict() if self.aar else None,
        }


@dataclass
class ArcChain:
    sets: list[ArcSet]
    status: str  # none, pass, fail
    problems: list[str]

    def to_dict(self) -> dict:
        return {"status": self.status, "problems": self.problems, "sets": [s.to_dict() for s in self.sets],
                "note": "Structural check only: ARC signatures are not cryptographically verified."}


def _instance(tags: dict[str, str]) -> int | None:
    try:
        return int(tags.get("i", ""))
    except ValueError:
        return None


def parse_arc(msg: ParsedMessage) -> ArcChain:
    sets: dict[int, ArcSet] = {}
    problems: list[str] = []
    counts: dict[tuple[str, int], int] = {}
    for name, kind in (("ARC-Seal", "seal"), ("ARC-Message-Signature", "ams"),
                       ("ARC-Authentication-Results", "aar")):
        for h in msg.get_all(name):
            val = h.unfolded
            if kind == "aar":
                m = re.match(r"\s*i\s*=\s*(\d+)\s*;(.*)$", val, re.S)
                if not m:
                    problems.append(f"{name} on line {h.line} has no i= instance.")
                    continue
                inst = int(m.group(1))
                ar = parse_auth_results(m.group(2), h.line)
                ar.instance = inst
                sets.setdefault(inst, ArcSet(inst)).aar = ar
            else:
                tags = parse_tag_list(val)
                inst = _instance(tags)
                if inst is None:
                    problems.append(f"{name} on line {h.line} has no valid i= tag.")
                    continue
                setattr(sets.setdefault(inst, ArcSet(inst)), kind, tags)
            counts[(kind, inst)] = counts.get((kind, inst), 0) + 1
    if not sets and not problems:
        return ArcChain([], "none", [])
    ordered = [sets[k] for k in sorted(sets)]
    n = len(ordered)
    if [s.instance for s in ordered] != list(range(1, n + 1)):
        problems.append("ARC instances are not a contiguous run starting at i=1.")
    if n > 50:
        problems.append("More than 50 ARC sets.")
    for (kind, inst), c in sorted(counts.items()):
        if c > 1:
            problems.append(f"Duplicate {kind.upper()} for i={inst}.")
    for s in ordered:
        for kind in ("seal", "ams", "aar"):
            if getattr(s, kind) is None:
                problems.append(f"ARC set i={s.instance} is missing its {kind.upper()} header.")
        cv = (s.seal or {}).get("cv", "").lower()
        if s.seal is not None:
            if cv == "fail":
                problems.append(f"ARC-Seal i={s.instance} records cv=fail.")
            elif s.instance == 1 and cv != "none":
                problems.append("ARC-Seal i=1 must have cv=none.")
            elif s.instance > 1 and cv != "pass":
                problems.append(f"ARC-Seal i={s.instance} should have cv=pass, has cv={cv or 'missing'}.")
    return ArcChain(ordered, "fail" if problems else "pass", problems)


def all_auth_results(msg: ParsedMessage) -> list[AuthResults]:
    return [parse_auth_results(h.unfolded, h.line) for h in msg.get_all("Authentication-Results")]


def all_received_spf(msg: ParsedMessage) -> list[ReceivedSPF]:
    return [parse_received_spf(h.unfolded, h.line) for h in msg.get_all("Received-SPF")]
