from conftest import build
from eml_trace.authres import parse_arc, parse_auth_results, parse_received_spf, parse_tag_list, split_comments
from eml_trace.parse import load_bytes


def test_auth_results_full():
    ar = parse_auth_results(
        ' mx.example.net 1; spf=pass (sender IP is 192.0.2.1) smtp.mailfrom="b@example.com";\r\n\t'
        "dkim=pass (2048-bit key) header.d=example.com header.s=s1 header.b=AbCd;"
        ' dmarc=fail (p=reject sp=none dis=quarantine) header.from=example.com; arc=none; auth=pass smtp.auth=u'
        ' reason="looks fine"')
    assert ar.authserv_id == "mx.example.net"
    methods = [r.method for r in ar.results]
    assert methods == ["spf", "dkim", "dmarc", "arc", "auth"]
    assert ar.find("spf")[0].props["smtp.mailfrom"] == "b@example.com"
    assert ar.find("dkim")[0].props["header.d"] == "example.com"
    dm = ar.find("dmarc")[0]
    assert dm.result == "fail" and dm.props["policy.p"] == "reject" and dm.props["policy.dis"] == "quarantine"
    assert ar.find("auth")[0].reason == "looks fine"


def test_auth_results_none():
    ar = parse_auth_results("mx.example.net; none")
    assert ar.results == []


def test_split_comments_nested_and_quoted():
    text, comments = split_comments('a (b (c) d) "x (not) y" e')
    assert comments == ["b (c) d"]
    assert '"x (not) y"' in text


def test_received_spf():
    r = parse_received_spf("Softfail (mx.example.net: transitioning domain) client-ip=192.0.2.9; "
                           "envelope-from=\"b@example.org\"; helo=h.example.org;")
    assert r.result == "softfail"
    assert r.props["envelope-from"] == "b@example.org"
    assert r.props["client-ip"] == "192.0.2.9"


def test_tag_list():
    t = parse_tag_list("v=1; a=rsa-sha256; b=ab c\r\n\tde; h=From : To; x")
    assert t["b"] == "abcde"
    assert t["h"] == "From : To"
    assert "x" not in t


def _arc(sets):
    extra = []
    for i, cv, missing in sets:
        if missing != "seal":
            extra.append(f"ARC-Seal: i={i}; a=rsa-sha256; cv={cv}; d=lists.example.net; s=a; b=AAAA")
        if missing != "ams":
            extra.append(f"ARC-Message-Signature: i={i}; a=rsa-sha256; d=lists.example.net; s=a; h=from; bh=x; b=AAAA")
        if missing != "aar":
            extra.append(f"ARC-Authentication-Results: i={i}; lists.example.net; dmarc=pass header.from=example.com")
    return parse_arc(load_bytes(build(extra=extra)))


def test_arc_valid_chain():
    chain = _arc([(1, "none", None), (2, "pass", None)])
    assert chain.status == "pass"
    assert [s.instance for s in chain.sets] == [1, 2]
    assert chain.sets[0].aar.find("dmarc")[0].result == "pass"


def test_arc_problems():
    assert _arc([(1, "pass", None)]).status == "fail"  # i=1 must be cv=none
    assert _arc([(1, "none", None), (2, "fail", None)]).status == "fail"
    assert _arc([(1, "none", None), (3, "pass", None)]).status == "fail"  # gap
    assert _arc([(1, "none", "ams")]).status == "fail"
    assert _arc([]).status == "none"
