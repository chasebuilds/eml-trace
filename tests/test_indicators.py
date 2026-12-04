"""Every indicator, positive and negative. Messages are tiny synthetic builds from conftest."""

import base64

import pytest

from conftest import BASE_HEADERS, ids, run
from eml_trace.dkim import KeyStore, canon_body, sign
from eml_trace.indicators import RULES, score

AR_OK = BASE_HEADERS["Authentication-Results"]
PUNY = "xn--" + "аccounts".encode("punycode").decode() + ".example.org"


def mixed(filename: str, ctype: str = "application/octet-stream") -> tuple[dict, str]:
    over = {"Content-Type": 'multipart/mixed; boundary="BB"'}
    body = ("--BB\nContent-Type: text/plain\n\nSee attached.\n--BB\n"
            f'Content-Type: {ctype}; name="{filename}"\nContent-Disposition: attachment; filename="{filename}"\n'
            "Content-Transfer-Encoding: base64\n\nAAAA\n--BB--\n")
    return over, body


def html(markup: str) -> dict:
    return {"over": {"Content-Type": "text/html; charset=utf-8"}, "body": markup + "\n"}


def hops(*received: str) -> dict:
    return {"Received": None}, [f"Received: {r}" for r in received]


def recv(frm, ip, by, t, helo=None):
    return f"from {helo or frm} ({frm} [{ip}]) by {by} with ESMTP id X; Mon, 2 Mar 2026 {t} +0000"


def test_base_is_clean():
    rep = run()
    assert ids(rep) == {"dmarc_aligned_pass"}
    assert rep.verdict == "low-risk"
    assert rep.score == 0


CASES = {
    # id: (positive kwargs, negative kwargs)
    "spf_fail": ({"over": {"Authentication-Results": "mx.example.net; spf=fail smtp.mailfrom=ops@example.com"}},
                 {"over": {"Authentication-Results": "mx.example.net; spf=pass smtp.mailfrom=ops@example.com"}}),
    "spf_softfail": ({"over": {"Authentication-Results": "mx.example.net; spf=softfail smtp.mailfrom=ops@example.com"}},
                     {}),
    "spf_missing": ({"over": {"Authentication-Results": "mx.example.net; dkim=pass header.d=example.com"}}, {}),
    "dkim_fail": ({"over": {"Authentication-Results": AR_OK.replace("dkim=pass", "dkim=fail")}}, {}),
    "dkim_missing": ({"over": {"Authentication-Results": "mx.example.net; spf=pass smtp.mailfrom=ops@example.com"}},
                     {}),
    "dmarc_fail": ({"over": {"Authentication-Results": AR_OK.replace("dmarc=pass", "dmarc=fail")}}, {}),
    "dmarc_unaligned": (
        {"over": {"Authentication-Results": "mx.example.net; spf=pass smtp.mailfrom=b@example.net; dkim=none"}},
        {"over": {"Authentication-Results": "mx.example.net; spf=pass smtp.mailfrom=b@mail.example.com; dkim=none"}}),
    "auth_missing": ({"over": {"Authentication-Results": None}}, {}),
    "multiple_from": ({"extra": ["From: Other <other@example.org>"]}, {}),
    "display_name_spoof": ({"over": {"From": '"ceo@example.org" <ops@example.com>'}},
                           {"over": {"From": '"ops@mail.example.com" <ops@example.com>'}}),
    "display_name_brand": ({"over": {"From": '"billing.example.com Team" <ops@example.com>'}},
                           {"over": {"From": '"Billing Team" <ops@example.com>'}}),
    "lookalike_domain": ({"over": {"From": "Billing <b@biling.example.com>"}},
                         {"over": {"From": "Billing <b@mail.billing.example.com>"}}),
    "punycode_domain": ({"over": {"From": f"Accounts <a@{PUNY}>"}}, {}),
    "reply_to_divergence": ({"over": {"Reply-To": "<pay@example.org>"}},
                            {"over": {"Reply-To": "<help@support.example.com>"}}),
    "return_path_mismatch": ({"over": {"Return-Path": "<b@example.net>"}},
                             {"over": {"Return-Path": "<b@bounce.example.com>"}}),
    "freemail_impersonation": ({"over": {"From": "Security Team <a@webmail.example.org>"}},
                               {"over": {"From": "Reader Two <a@webmail.example.org>"}}),
    "message_id_missing": ({"over": {"Message-ID": None}}, {}),
    "message_id_mismatch": ({"over": {"Message-ID": "<x1@example.org>"}},
                            {"over": {"Message-ID": "<x1@mailer.example.com>"}}),
    "xmailer_anomaly": ({"extra": ["X-Mailer: PHPMailer 5.2.1"]}, {"extra": ["X-Mailer: Example Mail 3.1"]}),
    "date_missing": ({"over": {"Date": None}}, {}),
}


@pytest.mark.parametrize("rid", sorted(CASES))
def test_header_indicators(rid):
    pos, neg = CASES[rid]
    assert rid in ids(run(**pos)), rid
    assert rid not in ids(run(**neg)), rid


def test_freemail_in_chain():
    over, extra = hops(recv("smtp.webmail.example.org", "192.0.2.5", "mx.example.net", "10:00:05"))
    assert "freemail_in_chain" in ids(run(over, extra))
    over, extra = hops(recv("smtp.example.com", "192.0.2.5", "mx.example.net", "10:00:05"))
    assert "freemail_in_chain" not in ids(run(over, extra))


def test_base64_html_only():
    b64 = base64.b64encode(b"<p>Hi</p>").decode()
    over = {"Content-Type": "text/html; charset=utf-8", "Content-Transfer-Encoding": "base64"}
    assert "base64_html_only" in ids(run(over, body=b64 + "\n"))
    over_alt = {"Content-Type": 'multipart/alternative; boundary="A"'}
    body = ("--A\nContent-Type: text/plain\n\nHi\n--A\nContent-Type: text/html\nContent-Transfer-Encoding: base64\n\n"
            f"{b64}\n--A--\n")
    assert "base64_html_only" not in ids(run(over_alt, body=body))


@pytest.mark.parametrize("name,expected", [
    ("invoice.pdf.exe", {"attachment_double_ext", "attachment_executable"}),
    ("report‮xcod.exe", {"attachment_double_ext", "attachment_executable"}),
    ("setup.js", {"attachment_executable"}),
    ("budget.xlsm", {"attachment_macro"}),
    ("files.zip", {"attachment_archive"}),
    ("scan.pdf.zip", {"attachment_double_ext", "attachment_archive"}),
    ("report.pdf", set()),
    ("photo.jpg", set()),
])
def test_attachments(name, expected):
    over, body = mixed(name)
    got = {i for i in ids(run(over, body=body)) if i.startswith("attachment_")}
    assert got == expected


@pytest.mark.parametrize("markup,rid", [
    ('<a href="https://login.example.net/x">https://billing.example.com/account</a>', "link_text_mismatch"),
    ('<a href="http://203.0.113.5/x">Sign in</a>', "link_ip_literal"),
    ('<a href="https://biling.example.com/x">Sign in</a>', "link_lookalike"),
    (f'<a href="https://{PUNY}/x">Sign in</a>', "link_punycode"),
])
def test_link_positive(markup, rid):
    assert rid in ids(run(**html(markup)))


def test_link_negative():
    rep = run(**html('<a href="https://www.example.com/a">example.com/a</a> <a href="https://example.com/b">Docs</a>'))
    assert not {i for i in ids(rep) if i.startswith("link_")}
    assert len(rep.content.links) == 2


def test_plain_text_links_extracted():
    rep = run(body="See https://docs.example.com/page and http://203.0.113.7/x\n")
    assert [link.host for link in rep.content.links] == ["docs.example.com", "203.0.113.7"]
    assert "link_ip_literal" in ids(rep)


def test_hop_indicators():
    over, extra = hops(
        recv("c.example.net", "198.51.100.3", "mx.example.net", "09:00:00"),
        recv("inner.example.org", "10.1.1.1", "c.example.net", "10:00:20"),
        recv("a.example.org", "192.0.2.1", "inner.example.org", "10:00:30", helo="pc.example.com"),
    )
    got = ids(run(over, extra))
    assert {"hop_impossible_order", "hop_private_odd", "hop_helo_mismatch"} <= got


def test_clock_skew_only():
    over, extra = hops(
        recv("b.example.net", "198.51.100.2", "mx.example.net", "10:00:01"),
        recv("a.example.com", "192.0.2.1", "b.example.net", "10:00:10"),
    )
    got = ids(run(over, extra))
    assert "hop_clock_skew" in got and "hop_impossible_order" not in got


ARC_OK = [
    "ARC-Seal: i=1; a=rsa-sha256; cv=none; d=lists.example.net; s=a; b=AAAA",
    "ARC-Message-Signature: i=1; a=rsa-sha256; d=lists.example.net; s=a; h=from; bh=x; b=AAAA",
    "ARC-Authentication-Results: i=1; lists.example.net; spf=pass smtp.mailfrom=example.com; "
    "dkim=pass header.d=example.com; dmarc=pass header.from=example.com",
]


def test_arc_rescue_and_broken():
    ar_fail = AR_OK.replace("dmarc=pass", "dmarc=fail").replace("dkim=pass", "dkim=fail")
    rep = run({"Authentication-Results": ar_fail}, extra=ARC_OK)
    assert {"arc_rescue", "dmarc_fail"} <= ids(rep)
    assert "dkim_fail" not in ids(rep)  # explained by the ARC record
    broken = [ARC_OK[0].replace("cv=none", "cv=fail"), *ARC_OK[1:]]
    rep2 = run({"Authentication-Results": ar_fail}, extra=broken)
    assert "arc_broken" in ids(rep2) and "arc_rescue" not in ids(rep2)
    assert "arc_rescue" not in ids(run(extra=ARC_OK))  # nothing to rescue


def _signed(key, body, length=None, change_subject=False):
    hdr = dict(BASE_HEADERS)
    raw = [f"{k}: {v}" for k, v in hdr.items()]
    sig = sign(raw, body.encode(), key, "example.com", "s1", ["from", "to", "subject", "date"], length=length)
    return sig


def test_dkim_offline_indicators(key):
    store = KeyStore({"s1._domainkey.example.com": key.public.dkim_txt()})
    body = "Hello.\r\n"
    sig = _signed(key, body)
    sig_name, sig_val = sig.split(": ", 1)
    clean = run(extra=[], body=body, keys=store, over={})
    assert "dkim_body_hash_fail" not in ids(clean)
    # The signature header is added at the bottom; selection by name still finds it.
    rep_ok = run(extra=[f"{sig_name}: {sig_val}"], body="Hello.\n", keys=store)
    assert rep_ok.dkim[0].signature == "pass", rep_ok.dkim[0].to_dict()
    assert not {"dkim_body_hash_fail", "dkim_signature_fail"} & ids(rep_ok)
    rep_body = run(extra=[sig], body="Hello. Changed.\n", keys=store)
    assert "dkim_body_hash_fail" in ids(rep_body)
    rep_hdr = run(over={"Subject": "Changed"}, extra=[sig], body="Hello.\n", keys=store)
    assert "dkim_signature_fail" in ids(rep_hdr)
    assert "dmarc_aligned_pass" not in ids(rep_hdr)


def test_length_tag_indicators(key):
    n = len(canon_body(b"Hello.\r\n", "relaxed"))
    sig = _signed(key, "Hello.\r\n", length=n)
    assert "dkim_length_tag" in ids(run(extra=[sig], body="Hello.\n"))
    got = ids(run(extra=[sig], body="Hello.\nPay the new account.\n"))
    assert "dkim_unsigned_append" in got and "dkim_length_tag" not in got


def test_every_rule_has_a_test():
    tested = set(CASES) | {"freemail_in_chain", "base64_html_only", "attachment_double_ext", "attachment_executable",
                           "attachment_macro", "attachment_archive", "link_text_mismatch", "link_ip_literal",
                           "link_lookalike", "link_punycode", "hop_impossible_order", "hop_private_odd",
                           "hop_helo_mismatch", "hop_clock_skew", "arc_rescue", "arc_broken", "dkim_body_hash_fail",
                           "dkim_signature_fail", "dkim_length_tag", "dkim_unsigned_append", "dmarc_aligned_pass"}
    assert tested == set(RULES)


def test_score_clamps_and_verdicts():
    rep = run({"From": '"ceo@example.org" <x@biling.example.com>', "Authentication-Results": None,
               "Message-ID": None, "Reply-To": "<p@example.org>"})
    assert rep.score == 100 and rep.verdict == "likely-spoofed"
    assert score([])[0] == 0
