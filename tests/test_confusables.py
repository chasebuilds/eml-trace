import pytest

from eml_trace.confusables import check_lookalike, has_punycode, osa_distance, scripts, skeleton, to_unicode

PROTECTED = ["billing.example.com", "accounts.example.org"]
CYR_A = "а"


def puny(label):
    return "xn--" + label.encode("punycode").decode()


@pytest.mark.parametrize("a,b,d", [
    ("billing", "billing", 0), ("billing", "biling", 1), ("billing", "bililng", 1), ("abc", "xyz", 3),
    ("", "abc", 3), ("ab", "ba", 1),
])
def test_osa(a, b, d):
    assert osa_distance(a, b) == d


def test_skeleton_maps_confusables():
    assert skeleton(f"{CYR_A}ccounts") == "accounts"
    assert skeleton("bi11ing") == skeleton("billing")
    assert skeleton("rnicro") == "micro"
    assert skeleton("раy") == "pay"  # Cyrillic er + a


def test_punycode_round_trip():
    d = puny(f"{CYR_A}ccounts") + ".example.org"
    assert has_punycode(d)
    assert to_unicode(d) == f"{CYR_A}ccounts.example.org"
    assert scripts(to_unicode(d)) == {"CYRILLIC", "LATIN"}
    assert to_unicode("xn--!!bad.example.com") == "xn--!!bad.example.com"


@pytest.mark.parametrize("domain,reason", [
    ("biling.example.com", "edit distance"),
    ("bi11ing.example.com", "skeleton"),
    ("acc0unts.example.org", "skeleton"),
    (puny(f"{CYR_A}ccounts") + ".example.org", "punycode"),
    ("billing.example.com.example.net", "embedded"),
])
def test_lookalike_positive(domain, reason):
    hits = check_lookalike(domain, PROTECTED)
    assert hits, domain
    assert any(reason in r for h in hits for r in h.reasons)


@pytest.mark.parametrize("domain", [
    "billing.example.com", "mail.billing.example.com", "example.net", "shipping.example.com", "news.example.org", "",
])
def test_lookalike_negative(domain):
    assert check_lookalike(domain, PROTECTED) == []
