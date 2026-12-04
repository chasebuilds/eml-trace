"""Tolerant date parsing for Date: and Received: timestamps.

Real mail carries RFC 5322 dates, obsolete two-digit years, named zones,
asctime-style stamps and ISO 8601. Every parse returns an aware datetime or None.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta, timezone

_MONTHS = {m: i for i, m in enumerate(
    ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"], start=1)}

# Named zones from RFC 5322 section 4.3 plus a few common extras. Military
# single letters other than Z are unreliable in practice and treated as unknown.
ZONES = {
    "UT": 0, "UTC": 0, "GMT": 0, "Z": 0,
    "EST": -5, "EDT": -4, "CST": -6, "CDT": -5, "MST": -7, "MDT": -6, "PST": -8, "PDT": -7,
    "CET": 1, "CEST": 2, "BST": 1, "JST": 9, "AEST": 10, "AEDT": 11,
}


@dataclass
class ParsedDate:
    dt: datetime | None
    assumed_utc: bool = False
    raw: str = ""

    @property
    def ok(self) -> bool:
        return self.dt is not None


_ISO = re.compile(
    r"^(\d{4})-(\d{2})-(\d{2})[T ](\d{1,2}):(\d{2})(?::(\d{2})(?:\.\d+)?)?\s*(Z|[+-]\d{2}:?\d{2})?$", re.I)
_DMY = re.compile(
    r"^(\d{1,2})[\s-]+([A-Za-z]{3,9})\.?[\s-]+(\d{2,4})\s+(\d{1,2}):(\d{2})(?::(\d{2}))?(?:\.\d+)?"
    r"(?:\s*([+-]\d{2}:?\d{2}|[A-Za-z]{1,5}))?(?:\s+[A-Za-z]{1,5})?$")
_MDY = re.compile(
    r"^([A-Za-z]{3,9})\.?\s+(\d{1,2}),?\s+(?:(\d{4})\s+)?(\d{1,2}):(\d{2})(?::(\d{2}))?(?:\.\d+)?"
    r"(?:\s*([+-]\d{2}:?\d{2}|[A-Za-z]{1,5}))?(?:\s+(\d{4}))?(?:\s*([+-]\d{2}:?\d{2}|[A-Za-z]{1,5}))?$")


def _strip_comments(s: str) -> str:
    out, depth = [], 0
    for ch in s:
        if ch == "(":
            depth += 1
        elif ch == ")" and depth:
            depth -= 1
        elif not depth:
            out.append(ch)
    return "".join(out)


def _zone(z: str | None) -> tuple[timezone | None, bool]:
    if not z:
        return UTC, True
    z = z.strip()
    m = re.fullmatch(r"([+-])(\d{2}):?(\d{2})", z)
    if m:
        hours, mins = int(m.group(2)), int(m.group(3))
        if hours > 23 or mins > 59:
            return None, False
        delta = timedelta(hours=hours, minutes=mins)
        return timezone(-delta if m.group(1) == "-" else delta), False
    off = ZONES.get(z.upper())
    if off is None:
        return UTC, True
    return timezone(timedelta(hours=off)), False


def _year(y: str) -> int:
    v = int(y)
    if len(y) == 2:
        return 2000 + v if v < 50 else 1900 + v
    if len(y) == 3:
        return 1900 + v
    return v


def _build(y, mo, d, hh, mm, ss, zone) -> ParsedDate | None:
    tz, assumed = _zone(zone)
    if tz is None:
        return None
    try:
        dt = datetime(_year(y), mo, int(d), int(hh), int(mm), int(ss or 0), tzinfo=tz)
    except (ValueError, OverflowError):
        return None
    return ParsedDate(dt, assumed)


def parse_date(raw: str) -> ParsedDate:
    """Parse a mail date. Returns ParsedDate(dt=None) when nothing fits."""
    s = re.sub(r"\s+", " ", _strip_comments(raw or "")).strip().rstrip(";").strip()
    s = re.sub(r"^[A-Za-z]{2,9},?\s+", "", s) if re.match(r"^[A-Za-z]{2,9},", s) else s
    # Drop a leading weekday without a comma, but not a month name (asctime form).
    first = s.split(" ", 1)[0].lower()[:3] if s else ""
    if first and first not in _MONTHS and re.match(r"^[A-Za-z]{3,9} ", s):
        s = s.split(" ", 1)[1]
    result: ParsedDate | None = None
    m = _ISO.match(s)
    if m:
        y, mo, d, hh, mm, ss, z = m.groups()
        result = _build(y, int(mo), d, hh, mm, ss, z)
    if result is None:
        m = _DMY.match(s)
        if m:
            d, mon, y, hh, mm, ss, z = m.groups()
            mo = _MONTHS.get(mon[:3].lower())
            if mo:
                result = _build(y, mo, d, hh, mm, ss, z)
    if result is None:
        m = _MDY.match(s)
        if m:
            mon, d, y1, hh, mm, ss, z1, y2, z2 = m.groups()
            mo = _MONTHS.get(mon[:3].lower())
            y = y1 or y2
            if mo and y:
                result = _build(y, mo, d, hh, mm, ss, z1 or z2)
    if result is None:
        return ParsedDate(None, False, raw or "")
    result.raw = raw or ""
    return result
