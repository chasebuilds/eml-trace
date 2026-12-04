"""Canonicalization vectors written from the rules in RFC 6376 section 3.4."""

import pytest

from eml_trace.dkim import canon_body, canon_header, parse_c, strip_b_value

# RFC 6376 section 3.4.6 example
HEADERS = ["A: X", "B : Y\t\r\n\tZ  "]
BODY = b" C \r\nD \t E\r\n\r\n\r\n"


def test_example_relaxed_headers():
    assert "".join(canon_header(h, "relaxed") for h in HEADERS) == "a:X\r\nb:Y Z\r\n"


def test_example_simple_headers():
    assert "".join(canon_header(h, "simple") for h in HEADERS) == "A: X\r\nB : Y\t\r\n\tZ  \r\n"


def test_example_relaxed_body():
    assert canon_body(BODY, "relaxed") == b" C\r\nD E\r\n"


def test_example_simple_body():
    assert canon_body(BODY, "simple") == b" C \r\nD \t E\r\n"


@pytest.mark.parametrize("body,simple,relaxed", [
    (b"", b"\r\n", b""),  # empty body: simple is CRLF, relaxed is empty (errata 1384)
    (b"\r\n", b"\r\n", b""),
    (b"\r\n\r\n\r\n", b"\r\n", b""),
    (b"abc", b"abc\r\n", b"abc\r\n"),  # missing final CRLF is added
    (b"abc  \r\n", b"abc  \r\n", b"abc\r\n"),
    (b"a\t\tb\r\n", b"a\t\tb\r\n", b"a b\r\n"),
    (b"  \r\nx\r\n", b"  \r\nx\r\n", b"\r\nx\r\n"),  # whitespace-only line becomes empty in relaxed
    (b"x\r\n \r\n\t\r\n", b"x\r\n \r\n\t\r\n", b"x\r\n"),  # trailing WSP-only lines are empty lines in relaxed
    (b"line\nbare lf\n", b"line\r\nbare lf\r\n", b"line\r\nbare lf\r\n"),
])
def test_body_rules(body, simple, relaxed):
    assert canon_body(body, "simple") == simple
    assert canon_body(body, "relaxed") == relaxed


@pytest.mark.parametrize("raw,relaxed", [
    ("Subject:  Hello   World  ", "subject:Hello World\r\n"),
    ("SUBJECT:x", "subject:x\r\n"),
    ("Subject: a\r\n  b\r\n\tc", "subject:a b c\r\n"),
    ("X-Empty:", "x-empty:\r\n"),
    ("X-Tab:\tv", "x-tab:v\r\n"),
])
def test_header_rules(raw, relaxed):
    assert canon_header(raw, "relaxed") == relaxed
    assert canon_header(raw, "simple") == raw + "\r\n"


@pytest.mark.parametrize("c,want", [
    (None, ("simple", "simple")), ("relaxed", ("relaxed", "simple")), ("relaxed/relaxed", ("relaxed", "relaxed")),
    ("simple/relaxed", ("simple", "relaxed")), ("Relaxed/Simple", ("relaxed", "simple")),
])
def test_parse_c(c, want):
    assert parse_c(c) == want


def test_strip_b_keeps_bh():
    raw = "DKIM-Signature: v=1; bh=AAAA; b=abc\r\n\tdef; d=example.com"
    assert strip_b_value(raw) == "DKIM-Signature: v=1; bh=AAAA; b=; d=example.com"
    assert strip_b_value("DKIM-Signature: v=1; b = xyz") == "DKIM-Signature: v=1; b ="
