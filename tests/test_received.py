"""Received header shapes, written by hand to mimic common MTAs. All values are anonymized placeholders."""

import pytest

from conftest import build, run
from eml_trace.parse import load_bytes
from eml_trace.received import analyze_chain, ip_class, parse_received

SHAPES = [
    # (name, header value, expected fields)
    ("postfix",
     "from mail.example.org (mail.example.org [192.0.2.10]) by mx.example.net (Postfix) with ESMTPS id 4AbC12 "
     "for <user@example.net>; Tue, 3 Dec 2024 10:00:00 +0000 (UTC)",
     {"helo": "mail.example.org", "rdns": "mail.example.org", "ip": "192.0.2.10", "by": "mx.example.net",
      "with_": "ESMTPS", "id": "4AbC12", "for_": "user@example.net"}),
    ("postfix-unknown-rdns",
     "from client.example.org (unknown [198.51.100.4]) by mx.example.net (Postfix) with ESMTP id 9ZZ; "
     "Tue, 3 Dec 2024 10:00:00 +0000",
     {"helo": "client.example.org", "rdns": "unknown", "ip": "198.51.100.4"}),
    ("sendmail-may-be-forged",
     "from helo.example.com (rdns.example.org [192.0.2.1] (may be forged)) by mx.example.net (8.15.2/8.15.2) "
     "with ESMTP id 4B3A1abc012345 for <user@example.net>; Tue, 3 Dec 2024 10:00:00 GMT",
     {"helo": "helo.example.com", "rdns": "rdns.example.org", "ip": "192.0.2.1", "id": "4B3A1abc012345"}),
    ("exim-ip-literal",
     "from [198.51.100.7] (helo=client.example.org) by mail.example.net with esmtpsa (TLS1.3) tls "
     "TLS_AES_256_GCM_SHA384 (Exim 4.96) (envelope-from <a@example.org>) id 1tAbCd-000123-Xy "
     "for b@example.net; Tue, 03 Dec 2024 10:00:00 +0000",
     {"helo": "client.example.org", "ip": "198.51.100.7", "by": "mail.example.net", "id": "1tAbCd-000123-Xy",
      "for_": "b@example.net"}),
    ("exim-rdns",
     "from host.example.org ([203.0.113.9] helo=laptop.example.com) by mail.example.net with esmtp (Exim 4.96) "
     "id 1x; Tue, 03 Dec 2024 10:00:00 +0000",
     {"helo": "laptop.example.com", "rdns": "host.example.org", "ip": "203.0.113.9"}),
    ("exchange-ipv6",
     "from EX01.corp.example.com (2001:db8::1) by EX02.corp.example.com (2001:db8::2) with Microsoft SMTP Server "
     "(version=TLS1_2, cipher=TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384) id 15.20.1234.5; Tue, 3 Dec 2024 10:00:01 +0000",
     {"helo": "EX01.corp.example.com", "ip": "2001:db8::1", "by": "ex02.corp.example.com", "id": "15.20.1234.5"}),
    ("by-only",
     "by 2001:db8:a05:6a10::1 with SMTP id abc123csp1234567; Tue, 3 Dec 2024 02:00:00 -0800 (PST)",
     {"by": "2001:db8:a05:6a10::1", "id": "abc123csp1234567", "ip": None}),
    ("qmail-invoked",
     "(qmail 12345 invoked by uid 89); 3 Dec 2024 10:00:00 -0000",
     {"by": None, "ip": None}),
    ("qmail-helo",
     "from unknown (HELO localhost) (192.0.2.5) by mx.example.net with SMTP; 3 Dec 2024 10:00:00 -0000",
     {"helo": "localhost", "ip": "192.0.2.5", "rdns": None}),
    ("ipv6-tagged",
     "from mail.example.org (mail.example.org [IPv6:2001:db8::77]) by mx.example.net with ESMTPS id Q1; "
     "Tue, 3 Dec 2024 10:00:00 +0000",
     {"ip": "2001:db8::77", "rdns": "mail.example.org"}),
    ("localhost-submission",
     "from [127.0.0.1] (localhost [127.0.0.1]) by smtp.example.org with ESMTPSA id XYZ; 03 Dec 2024 10:00:00 GMT",
     {"ip": "127.0.0.1", "helo": None, "rdns": "localhost"}),
    ("no-semicolon-date",
     "from a.example.org (a.example.org [192.0.2.2]) by b.example.net with SMTP id 1 Tue, 3 Dec 2024 10:00:00 +0000",
     {"ip": "192.0.2.2", "by": "b.example.net"}),
    ("semicolon-inside-comment",
     "from a.example.org (a.example.org [192.0.2.3]) by b.example.net (envelope; odd) with ESMTP id 2; "
     "Tue, 3 Dec 2024 10:00:00 +0000",
     {"ip": "192.0.2.3", "with_": "ESMTP"}),
]


@pytest.mark.parametrize("name,value,expected", SHAPES, ids=[s[0] for s in SHAPES])
def test_received_shapes(name, value, expected):
    hop = parse_received(value)
    for field, want in expected.items():
        assert getattr(hop, field) == want, (name, field, getattr(hop, field))
    assert hop.date is not None, name


def test_may_be_forged_flag():
    hop = parse_received(SHAPES[2][1])
    assert "may_be_forged" in hop.flags


def test_ip_classes():
    assert ip_class("10.1.2.3") == "private"
    assert ip_class("127.0.0.1") == "loopback"
    assert ip_class("192.0.2.1") == "documentation"
    assert ip_class("2001:db8::1") == "documentation"
    assert ip_class("169.254.1.1") == "link-local"
    assert ip_class("240.0.0.1") == "reserved"
    assert ip_class("not-an-ip") == "invalid"
    assert ip_class(None) == "none"
    assert ip_class("::ffff:10.0.0.1") == "private"


def _chain(received: list[str], date="Mon, 2 Mar 2026 10:00:00 +0000"):
    extra = [f"Received: {r}" for r in received]
    msg = load_bytes(build({"Received": None, "Date": date}, extra=extra))
    return analyze_chain(msg)


def test_order_and_delays():
    # Headers are listed newest first; hops come back oldest first.
    chain = _chain([
        "from b.example.net (b.example.net [198.51.100.2]) by c.example.net with ESMTP id 2; Mon, 2 Mar 2026 10:00:30 +0000",
        "from a.example.org (a.example.org [192.0.2.1]) by b.example.net with ESMTP id 1; Mon, 2 Mar 2026 10:00:10 +0000",
    ])
    assert [h.by for h in chain.hops] == ["b.example.net", "c.example.net"]
    assert chain.hops[0].delay_s is None
    assert chain.hops[1].delay_s == 20
    assert chain.findings == []


def test_impossible_order_and_skew():
    chain = _chain([
        "from c.example.net (c.example.net [198.51.100.3]) by d.example.net with ESMTP id 3; Mon, 2 Mar 2026 09:00:00 +0000",
        "from b.example.net (b.example.net [198.51.100.2]) by c.example.net with ESMTP id 2; Mon, 2 Mar 2026 10:00:20 +0000",
        "from a.example.org (a.example.org [192.0.2.1]) by b.example.net with ESMTP id 1; Mon, 2 Mar 2026 10:00:30 +0000",
    ])
    flags = [f["id"] for f in chain.findings]
    assert "hop_clock_skew" in flags  # 10s backwards
    assert "hop_impossible_order" in flags  # an hour backwards


def test_private_between_public():
    chain = _chain([
        "from r.example.net (r.example.net [198.51.100.9]) by mx.example.net with ESMTP id 3; Mon, 2 Mar 2026 10:00:03 +0000",
        "from inner.example.org (inner.example.org [10.1.1.1]) by r.example.net with ESMTP id 2; Mon, 2 Mar 2026 10:00:02 +0000",
        "from a.example.org (a.example.org [192.0.2.1]) by inner.example.org with ESMTP id 1; Mon, 2 Mar 2026 10:00:01 +0000",
    ])
    assert any(f["id"] == "hop_private_odd" for f in chain.findings)


def test_private_at_edges_is_normal():
    chain = _chain([
        "from mx.example.net (mx.example.net [10.0.0.5]) by store.example.net with LMTP id 3; Mon, 2 Mar 2026 10:00:03 +0000",
        "from a.example.org (a.example.org [192.0.2.1]) by mx.example.net with ESMTP id 2; Mon, 2 Mar 2026 10:00:02 +0000",
        "from laptop (laptop [192.168.1.20]) by a.example.org with ESMTPSA id 1; Mon, 2 Mar 2026 10:00:01 +0000",
    ])
    assert not any(f["id"] == "hop_private_odd" for f in chain.findings)


def test_helo_mismatch_and_date_after_first_hop():
    chain = _chain([
        "from mail.example.com (host-1.dsl.example.net [192.0.2.44]) by mx.example.net with ESMTP id 1; "
        "Mon, 2 Mar 2026 10:00:00 +0000"], date="Mon, 2 Mar 2026 11:00:00 +0000")
    ids_ = [f["id"] for f in chain.findings]
    assert "hop_helo_mismatch" in ids_
    assert "hop_clock_skew" in ids_


def test_no_received_headers():
    rep = run({"Received": None})
    assert rep.chain.hops == []
