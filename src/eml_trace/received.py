"""Received-chain parsing and hop analysis (RFC 5321 trace fields).

Nothing is looked up. HELO names, reverse-DNS names and IPs are read only as
the receiving server wrote them into the header.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from datetime import datetime

from .dates import parse_date
from .domains import org_domain
from .parse import ParsedMessage

KEYWORDS = ("from", "by", "via", "with", "id", "for")

_PRIVATE = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7")]
_LOOPBACK = [ipaddress.ip_network(n) for n in ("127.0.0.0/8", "::1/128")]
_LINKLOCAL = [ipaddress.ip_network(n) for n in ("169.254.0.0/16", "fe80::/10")]
_DOC = [ipaddress.ip_network(n) for n in (
    "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")]
_RESERVED = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "240.0.0.0/4", "224.0.0.0/4", "198.18.0.0/15", "::/128")]


def ip_class(ip: str | None) -> str:
    """public, documentation, private, loopback, link-local, reserved, or invalid.

    Documentation ranges (RFC 5737, RFC 3849) count as internet-routable for the
    chain logic, so the synthetic corpus can model public hops with them.
    """
    if not ip:
        return "none"
    try:
        addr = ipaddress.ip_address(ip.split("%")[0])
    except ValueError:
        return "invalid"
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    for name, nets in (("loopback", _LOOPBACK), ("link-local", _LINKLOCAL), ("private", _PRIVATE),
                       ("documentation", _DOC), ("reserved", _RESERVED)):
        if any(addr.version == n.version and addr in n for n in nets):
            return name
    return "public"


def is_routable(cls: str) -> bool:
    return cls in ("public", "documentation")


@dataclass
class Hop:
    raw: str
    line: int
    from_text: str = ""
    helo: str | None = None
    rdns: str | None = None
    ip: str | None = None
    by: str | None = None
    with_: str | None = None
    id: str | None = None
    for_: str | None = None
    date: datetime | None = None
    date_raw: str = ""
    date_assumed_utc: bool = False
    index: int = 0  # 1 = oldest hop
    delay_s: float | None = None
    flags: list[str] = field(default_factory=list)

    @property
    def ip_class(self) -> str:
        return ip_class(self.ip)

    def to_dict(self) -> dict:
        return {
            "index": self.index, "line": self.line, "from": self.from_text, "helo": self.helo,
            "rdns": self.rdns, "ip": self.ip, "ip_class": self.ip_class, "by": self.by,
            "with": self.with_, "id": self.id, "for": self.for_,
            "date": self.date.isoformat() if self.date else None, "date_raw": self.date_raw,
            "delay_s": self.delay_s, "flags": list(self.flags),
        }


def _tokens(s: str) -> list[tuple[str, str]]:
    """Split into ('word', text) and ('comment', text) at paren depth 0."""
    toks: list[tuple[str, str]] = []
    i, n = 0, len(s)
    while i < n:
        ch = s[i]
        if ch.isspace():
            i += 1
        elif ch == "(":
            depth, j = 0, i
            while j < n:
                if s[j] == "\\":
                    j += 2
                    continue
                if s[j] == "(":
                    depth += 1
                elif s[j] == ")":
                    depth -= 1
                    if depth == 0:
                        break
                j += 1
            toks.append(("comment", s[i + 1:j]))
            i = j + 1
        else:
            j = i
            while j < n and not s[j].isspace() and s[j] != "(":
                j += 1
            toks.append(("word", s[i:j]))
            i = j
    return toks


def _split_date(s: str) -> tuple[str, str]:
    depth, last = 0, -1
    for i, ch in enumerate(s):
        if ch == "(":
            depth += 1
        elif ch == ")" and depth:
            depth -= 1
        elif ch == ";" and depth == 0:
            last = i
    if last >= 0:
        return s[:last], s[last + 1:].strip()
    m = re.search(r"((?:[A-Za-z]{3},\s*)?\d{1,2}\s+[A-Za-z]{3}\s+\d{2,4}\s+\d{1,2}:\d{2}.*)$", s)
    if m:
        return s[:m.start()], m.group(1)
    return s, ""


_IP_BRACKET = re.compile(r"\[(?:IPv6:)?([0-9A-Fa-f:.]+)\]")
_BARE_IP = re.compile(r"^(?:IPv6:)?([0-9]{1,3}(?:\.[0-9]{1,3}){3}|[0-9A-Fa-f]*:[0-9A-Fa-f:.]+)$")
_HOST = re.compile(r"^[A-Za-z0-9_](?:[A-Za-z0-9_.-]*[A-Za-z0-9])?$")


def _valid_ip(s: str) -> str | None:
    try:
        return str(ipaddress.ip_address(s))
    except ValueError:
        return None


def parse_received(value: str, line: int = 0) -> Hop:
    text = re.sub(r"\s+", " ", value).strip()
    clause_part, date_part = _split_date(text)
    hop = Hop(raw=text, line=line, date_raw=date_part)
    if date_part:
        pd = parse_date(date_part)
        hop.date, hop.date_assumed_utc = pd.dt, pd.assumed_utc
    clauses: dict[str, list[tuple[str, str]]] = {"pre": []}
    current = "pre"
    for kind, tok in _tokens(clause_part):
        if kind == "word" and tok.lower() in KEYWORDS and (tok.lower() not in clauses or tok.lower() == "with"):
            current = tok.lower()
            clauses.setdefault(current, [])
            continue
        clauses.setdefault(current, []).append((kind, tok))

    frm = clauses.get("from", [])
    if frm:
        hop.from_text = " ".join(f"({t})" if k == "comment" else t for k, t in frm)
        first = frm[0][1] if frm[0][0] == "word" else ""
        comments = [t for k, t in frm if k == "comment"]
        helo_in_comment = None
        for c in comments:
            m = re.search(r"\bhelo[= ]\s*([^\s)\]]+)", c, re.I)
            if m:
                helo_in_comment = m.group(1).strip("[]")
            if hop.ip is None:
                mb = _IP_BRACKET.search(c)
                if mb and _valid_ip(mb.group(1)):
                    hop.ip = _valid_ip(mb.group(1))
                else:
                    for w in c.replace(",", " ").split():
                        mm = _BARE_IP.match(w)
                        if mm and _valid_ip(mm.group(1)):
                            hop.ip = _valid_ip(mm.group(1))
                            break
            if hop.rdns is None and not m:
                words = c.split()
                if words and _HOST.match(words[0]) and not _BARE_IP.match(words[0]) and "=" not in words[0]:
                    hop.rdns = words[0].lower()
        first_bracket = _IP_BRACKET.fullmatch(first) if first else None
        if first_bracket and _valid_ip(first_bracket.group(1)):
            hop.ip = hop.ip or _valid_ip(first_bracket.group(1))
            hop.helo = helo_in_comment
        elif helo_in_comment and first:
            # Exim style: "from RDNS ([IP] helo=HELO)"
            hop.helo = helo_in_comment
            if first.lower() != "unknown":
                hop.rdns = first.lower()
        else:
            hop.helo = first or None
            if hop.helo and _valid_ip(hop.helo.strip("[]")):
                hop.ip = hop.ip or _valid_ip(hop.helo.strip("[]"))
        if hop.helo and hop.helo.lower() == "unknown" and helo_in_comment:
            hop.helo = helo_in_comment
    by = [t for k, t in clauses.get("by", []) if k == "word"]
    hop.by = by[0].lower() if by else None
    w = [t for k, t in clauses.get("with", []) if k == "word"]
    hop.with_ = " ".join(w) if w else None
    i = [t for k, t in clauses.get("id", []) if k == "word"]
    hop.id = i[0] if i else None
    f = [t for k, t in clauses.get("for", []) if k == "word"]
    hop.for_ = f[0].strip("<>") if f else None
    if any("may be forged" in t.lower() for k, t in frm if k == "comment"):
        hop.flags.append("may_be_forged")
    return hop


@dataclass
class Chain:
    hops: list[Hop]  # oldest first
    date_header: datetime | None
    findings: list[dict]

    def to_dict(self) -> dict:
        return {
            "hops": [h.to_dict() for h in self.hops],
            "date_header": self.date_header.isoformat() if self.date_header else None,
            "findings": self.findings,
            "total_transit_s": total_transit(self.hops),
        }


def total_transit(hops: list[Hop]) -> float | None:
    dated = [h.date for h in hops if h.date]
    if len(dated) < 2:
        return None
    return (dated[-1] - dated[0]).total_seconds()


SKEW_TOLERANCE_S = 2
IMPOSSIBLE_S = 300
SLOW_HOP_S = 3600


def analyze_chain(msg: ParsedMessage) -> Chain:
    received = msg.get_all("Received")
    hops = [parse_received(h.unfolded, h.line) for h in reversed(received)]
    findings: list[dict] = []
    for n, hop in enumerate(hops, start=1):
        hop.index = n
    prev_date = None
    for hop in hops:
        if hop.date is None:
            if hop.date_raw:
                hop.flags.append("date_unparsed")
        elif prev_date is not None:
            hop.delay_s = (hop.date - prev_date).total_seconds()
            if hop.delay_s < -IMPOSSIBLE_S:
                hop.flags.append("impossible_order")
                findings.append({"id": "hop_impossible_order", "hop": hop.index, "line": hop.line,
                                 "detail": f"Hop {hop.index} is stamped {-hop.delay_s:.0f}s before the hop that "
                                           "handed it the message."})
            elif hop.delay_s < -SKEW_TOLERANCE_S:
                hop.flags.append("clock_skew")
                findings.append({"id": "hop_clock_skew", "hop": hop.index, "line": hop.line,
                                 "detail": f"Hop {hop.index} is {-hop.delay_s:.0f}s earlier than the previous hop "
                                           "(small clock skew)."})
            elif hop.delay_s > SLOW_HOP_S:
                hop.flags.append("slow_hop")
        if hop.date is not None:
            prev_date = hop.date

    seen_routable = False
    for k, hop in enumerate(hops):
        cls = hop.ip_class
        if cls in ("reserved", "invalid"):
            hop.flags.append("reserved_ip")
            findings.append({"id": "hop_private_odd", "hop": hop.index, "line": hop.line,
                             "detail": f"Hop {hop.index} claims a {cls} source address {hop.ip}."})
        elif cls in ("private", "loopback", "link-local") and seen_routable:
            later_routable = any(is_routable(h.ip_class) for h in hops[k + 1:])
            if later_routable:
                hop.flags.append("private_between_public")
                findings.append({"id": "hop_private_odd", "hop": hop.index, "line": hop.line,
                                 "detail": f"Hop {hop.index} has {cls} address {hop.ip} between internet-facing hops; "
                                           "lower hops may be forged or the route is unusual."})
        if is_routable(cls):
            seen_routable = True
        helo, rdns = hop.helo, hop.rdns
        if helo and rdns and rdns != "unknown" and _HOST.match(helo) and not _valid_ip(helo) \
                and "." in helo and org_domain(helo) != org_domain(rdns):
            hop.flags.append("helo_rdns_mismatch")
            findings.append({"id": "hop_helo_mismatch", "hop": hop.index, "line": hop.line,
                             "detail": f"Hop {hop.index}: HELO '{helo}' does not match the stated reverse DNS "
                                       f"'{rdns}'."})

    date_hdr = msg.get("Date")
    date_dt = parse_date(date_hdr.unfolded).dt if date_hdr else None
    first_dated = next((h for h in hops if h.date), None)
    if date_dt and first_dated:
        gap = (date_dt - first_dated.date).total_seconds()
        if gap > 900:
            findings.append({"id": "hop_clock_skew", "hop": first_dated.index, "line": date_hdr.line,
                             "detail": f"The Date header is {gap / 60:.0f} minutes after the first hop timestamp."})
        elif gap < -7 * 86400:
            findings.append({"id": "hop_clock_skew", "hop": first_dated.index, "line": date_hdr.line,
                             "detail": f"The Date header is {-gap / 86400:.0f} days before the first hop."})
    return Chain(hops, date_dt, findings)
