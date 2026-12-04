import pytest

from conftest import run
from eml_trace.domains import aligned, is_freemail, org_domain


@pytest.mark.parametrize("domain,org", [
    ("example.com", "example.com"),
    ("mail.example.com", "example.com"),
    ("a.b.c.example.com", "example.com"),
    ("example.co.uk", "example.co.uk"),
    ("mail.example.co.uk", "example.co.uk"),
    ("shop.example.com.au", "example.com.au"),
    ("project.example.github.io", "example.github.io"),
    ("EXAMPLE.ORG.", "example.org"),
    ("com", "com"),
    ("co.uk", "co.uk"),
    ("", ""),
])
def test_org_domain(domain, org):
    assert org_domain(domain) == org


# (a, b, relaxed, strict)
TRUTH = [
    ("example.com", "example.com", True, True),
    ("mail.example.com", "example.com", True, False),
    ("example.com", "news.example.com", True, False),
    ("a.example.com", "b.example.com", True, False),
    ("example.com", "example.net", False, False),
    ("example.co.uk", "other.co.uk", False, False),  # different owners under a public suffix
    ("a.example.co.uk", "example.co.uk", True, False),
    ("x.github.io", "y.github.io", False, False),
    ("Example.COM", "example.com", True, True),
    ("", "example.com", False, False),
]


@pytest.mark.parametrize("a,b,relaxed,strict", TRUTH)
def test_alignment_truth_table(a, b, relaxed, strict):
    assert aligned(a, b, "relaxed") is relaxed
    assert aligned(a, b, "strict") is strict


def test_freemail():
    assert is_freemail("gmail.com") == "gmail.com"
    assert is_freemail("example.com") is None
    assert is_freemail("webmail.example.org", {"webmail.example.org"}) == "webmail.example.org"


AR = "mx.example.net; spf={spf} smtp.mailfrom=b@{mf}; {dkim}"


@pytest.mark.parametrize("spf,mf,dkim,relaxed,strict", [
    # SPF aligned and passing
    ("pass", "example.com", "dkim=none", "pass", "pass"),
    ("pass", "bounce.example.com", "dkim=none", "pass", "fail"),
    # SPF pass but unaligned, DKIM rescues
    ("pass", "example.net", "dkim=pass header.d=example.com", "pass", "pass"),
    ("pass", "example.net", "dkim=pass header.d=mail.example.com", "pass", "fail"),
    # nothing aligned
    ("pass", "example.net", "dkim=pass header.d=example.org", "fail", "fail"),
    # aligned but failing
    ("fail", "example.com", "dkim=fail header.d=example.com", "fail", "fail"),
    ("softfail", "example.com", "dkim=none", "fail", "fail"),
])
def test_computed_dmarc_truth_table(spf, mf, dkim, relaxed, strict):
    rep = run({"Authentication-Results": AR.format(spf=spf, mf=mf, dkim=dkim), "Return-Path": f"<b@{mf}>"})
    assert rep.auth.dmarc_relaxed == relaxed
    assert rep.auth.dmarc_strict == strict


def test_received_spf_fallback():
    rep = run({"Authentication-Results": None},
              extra=["Received-SPF: pass (example.net: domain of b@example.com designates 192.0.2.10 as permitted "
                     "sender) client-ip=192.0.2.10; envelope-from=b@example.com; helo=smtp.example.com;"])
    assert rep.auth.spf_source == "Received-SPF"
    assert rep.auth.spf_result == "pass"
    assert rep.auth.spf_domain == "example.com"
    assert rep.auth.dmarc_relaxed == "pass"


def test_no_auth_headers_is_unknown():
    rep = run({"Authentication-Results": None})
    assert rep.auth.dmarc_relaxed == "unknown"
