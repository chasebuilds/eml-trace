"""Malformed input must never crash any stage. Seeded, so failures are reproducible."""

import random

from conftest import small_key
from eml_trace.analyze import analyze
from eml_trace.dkim import KeyStore
from eml_trace.indicators import Settings
from eml_trace.output import to_json, to_sarif, to_text
from eml_trace.parse import load_bytes
from eml_trace.report_html import to_html

PIECES = [
    "Received: ", "from ", "by ", "with ", "id ", "for ", "(", ")", "[", "]", ";", ":", "=?utf-8?B?", "?=", "=?x?Q?",
    "DKIM-Signature: ", "v=1; a=rsa-sha256; b=", "bh=", "h=from:to", "l=", "99999999999", "-5", "c=relaxed/",
    "Authentication-Results: ", "spf=", "dkim=", "dmarc=", "pass", "fail", '"', "\\", "ARC-Seal: i=", "i=0;",
    "ARC-Authentication-Results: ", "From: ", "<", ">", "@", "example.com", "xn--", "xn--zz", "Date: ", "Tue, ",
    "32 Foo 99999 99:99:99 +9999", "192.0.2.1", "::", "2001:db8::", "999.999.1.1", "\t", " ", "\r\n", "\n", "\r\n ",
    "Content-Type: multipart/mixed; boundary=", "--", "text/html", "Content-Transfer-Encoding: base64",
    "filename=", ".exe", "‮", "\x00", "\xff", "<a href=", "http://[::1", "https://", "Reply-To: ", "Return-Path: ",
    "Received-SPF: ", "X-Mailer: ", "Message-ID: ", "а", "%", "ARC-Message-Signature: ", "cv=",
]


def random_message(rng: random.Random) -> bytes:
    parts = [rng.choice(PIECES) for _ in range(rng.randint(1, 80))]
    text = "".join(parts)
    data = text.encode("utf-8", "surrogatepass")
    if rng.random() < 0.3:
        data += bytes(rng.randrange(256) for _ in range(rng.randint(0, 64)))
    return data


def test_fuzz_never_crashes():
    rng = random.Random(20260302)
    keys = KeyStore(default=small_key().public.dkim_txt())
    settings = Settings(("billing.example.com",), frozenset({"webmail.example.org"}))
    for n in range(400):
        data = random_message(rng)
        rep = analyze(load_bytes(data, f"fuzz{n}.eml"), keys if n % 2 else None, settings)
        to_text(rep)
        to_json(rep)
        to_sarif([rep])
        to_html(rep)
        assert 0 <= rep.score <= 100


def test_edge_inputs():
    for data in (b"", b"\r\n", b"\x00\x01\x02", b":", b"From:", b"Received:\r\n\r\n", b"a" * 5000,
                 b"From: " + b"<" * 2000, b"Received: " + b"(" * 3000, b"DKIM-Signature: b=;bh=;h=;d=;s=\r\n\r\n"):
        rep = analyze(load_bytes(data))
        to_html(rep)
