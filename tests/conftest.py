"""Shared helpers. All data is synthetic: example.com/.net/.org and documentation IPs."""

from __future__ import annotations

import functools

import pytest

from eml_trace.analyze import analyze
from eml_trace.indicators import Settings
from eml_trace.parse import load_bytes
from eml_trace.rsa import generate_test_key

BASE_HEADERS = {
    "Return-Path": "<ops@example.com>",
    "Authentication-Results": "mx.example.net; spf=pass smtp.mailfrom=ops@example.com; "
                              "dkim=pass header.d=example.com; dmarc=pass (p=reject) header.from=example.com",
    "Received": "from smtp.example.com (smtp.example.com [192.0.2.10]) by mx.example.net (Postfix) with ESMTPS "
                "id AAA111 for <reader@example.net>; Mon, 2 Mar 2026 10:00:05 +0000",
    "From": "Ops Desk <ops@example.com>",
    "To": "<reader@example.net>",
    "Subject": "Status",
    "Date": "Mon, 2 Mar 2026 10:00:00 +0000",
    "Message-ID": "<abc123@example.com>",
    "MIME-Version": "1.0",
    "Content-Type": "text/plain; charset=utf-8",
}


def build(over: dict | None = None, extra: list[str] | None = None, body: str = "Hello.\n") -> bytes:
    hdrs = dict(BASE_HEADERS)
    for k, v in (over or {}).items():
        if v is None:
            hdrs.pop(k, None)
        else:
            hdrs[k] = v
    lines = [f"{k}: {v}" for k, v in hdrs.items()] + (extra or [])
    return ("\r\n".join(lines) + "\r\n\r\n" + body.replace("\n", "\r\n")).encode("utf-8")


def run(over=None, extra=None, body="Hello.\n", protected=("billing.example.com",), freemail=("webmail.example.org",),
        keys=None):
    msg = load_bytes(build(over, extra, body), "t.eml")
    return analyze(msg, keys, Settings(tuple(protected), frozenset(freemail)))


def ids(report) -> set[str]:
    return {i.id for i in report.indicators}


@functools.lru_cache(maxsize=4)
def small_key(seed: int = 11):
    """TEST KEY, never use: 1024-bit, seeded, made in memory for speed."""
    return generate_test_key(1024, seed)


@pytest.fixture
def key():
    return small_key()
