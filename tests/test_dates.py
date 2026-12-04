from datetime import UTC, datetime, timedelta

import pytest

from eml_trace.dates import parse_date

T = datetime(2024, 12, 3, 10, 0, 0, tzinfo=UTC)

CASES = [
    ("Tue, 3 Dec 2024 10:00:00 +0000", T),
    ("Tue, 03 Dec 2024 10:00:00 +0000 (UTC)", T),
    ("3 Dec 2024 10:00:00 -0000", T),
    ("Tue,  3 Dec 2024 02:00:00 -0800 (PST)", T),
    ("Tue, 3 Dec 2024 05:00:00 EST", T),
    ("Tue, 3 Dec 2024 10:00:00 GMT", T),
    ("Tue, 3 Dec 24 10:00:00 +0000", T),  # obsolete two-digit year
    ("Tue, 3 Dec 124 10:00:00 +0000", T.replace(year=2024)),  # three-digit year = 1900 + n
    ("Tue, 3 Dec 2024 10:00 +0000", T),  # no seconds
    ("Tue, 3 Dec 2024 11:00:00 +01:00", T),
    ("2024-12-03T10:00:00Z", T),
    ("2024-12-03 12:00:00+02:00", T),
    ("2024-12-03T10:00:00.123Z", T),
    ("Tue Dec  3 10:00:00 2024", T),  # asctime, no zone: assumed UTC
    ("Dec 3 2024 10:00:00 +0000", T),
    ("Tuesday, 3 December 2024 10:00:00 +0000", T),
    ("3-Dec-2024 10:00:00 +0000", T),
]


@pytest.mark.parametrize("raw,want", CASES)
def test_parse(raw, want):
    got = parse_date(raw)
    assert got.ok, raw
    if raw.startswith("Tue, 3 Dec 124"):
        assert got.dt.year == 2024
        return
    assert got.dt == want


def test_two_digit_year_pivot():
    assert parse_date("1 Jan 99 00:00:00 +0000").dt.year == 1999
    assert parse_date("1 Jan 49 00:00:00 +0000").dt.year == 2049


def test_assumed_utc_flag():
    assert parse_date("Tue Dec  3 10:00:00 2024").assumed_utc
    assert not parse_date("Tue, 3 Dec 2024 10:00:00 +0000").assumed_utc
    assert parse_date("Tue, 3 Dec 2024 10:00:00 XYZ").assumed_utc


@pytest.mark.parametrize("raw", ["", "garbage", "32 Dec 2024 10:00:00 +0000", "3 Foo 2024 10:00:00 +0000",
                                 "3 Dec 2024 25:00:00 +0000", "3 Dec 2024 10:00:00 +9999", None])
def test_bad_dates(raw):
    assert parse_date(raw).dt is None


def test_offset_preserved():
    d = parse_date("Tue, 3 Dec 2024 02:00:00 -0800").dt
    assert d.utcoffset() == timedelta(hours=-8)
