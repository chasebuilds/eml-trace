"""Offline DKIM verification. Keys are TEST KEYS generated in memory; none are stored."""

import base64
import hashlib

import pytest

from conftest import small_key
from eml_trace import rsa
from eml_trace.dkim import KeyStore, canon_body, parse_key_record, parse_zone_file, sign, verify_message
from eml_trace.parse import load_bytes

HEADERS = [
    "From: Ops Desk <ops@example.com>",
    "To: <reader@example.net>",
    "Subject: Quarterly numbers",
    "Date: Mon, 2 Mar 2026 10:00:00 +0000",
    "Message-ID: <q1@example.com>",
]
BODY = b"Numbers are in the portal.\r\n\r\nThanks.\r\n"
SIGNED = ["from", "to", "subject", "date", "message-id"]


def signed_message(key, canon="relaxed/relaxed", length=None, headers=None, body=BODY):
    headers = headers or HEADERS
    sig = sign(headers, body, key, "example.com", "s1", SIGNED, canon, length)
    return [sig, *headers], body


def to_msg(headers, body):
    return load_bytes(("\r\n".join(headers) + "\r\n\r\n").encode() + body)


def keys_for(key):
    return KeyStore({"s1._domainkey.example.com": key.public.dkim_txt()})


@pytest.mark.parametrize("canon", ["relaxed/relaxed", "simple/simple", "relaxed/simple", "simple/relaxed"])
def test_valid_signature(key, canon):
    h, b = signed_message(key, canon)
    [r] = verify_message(to_msg(h, b), keys_for(key))
    assert r.body_hash == "pass"
    assert r.signature == "pass"
    assert r.key_bits == 1024


def test_relaxed_survives_whitespace_refolding(key):
    h, b = signed_message(key, "relaxed/relaxed")
    h = [x.replace("Subject: Quarterly numbers", "Subject:   Quarterly\r\n   numbers") for x in h]
    b = b.replace(b"portal.", b"portal.   ")
    [r] = verify_message(to_msg(h, b), keys_for(key))
    assert (r.body_hash, r.signature) == ("pass", "pass")


def test_simple_breaks_on_whitespace(key):
    h, b = signed_message(key, "simple/simple")
    b = b.replace(b"portal.", b"portal. ")
    [r] = verify_message(to_msg(h, b), keys_for(key))
    assert r.body_hash == "fail"


def test_tampered_header(key):
    h, b = signed_message(key)
    h = [x.replace("Quarterly numbers", "URGENT wire transfer") for x in h]
    [r] = verify_message(to_msg(h, b), keys_for(key))
    assert r.body_hash == "pass"
    assert r.signature == "fail"


def test_tampered_body(key):
    h, b = signed_message(key)
    [r] = verify_message(to_msg(h, b + b"Appended footer\r\n"), keys_for(key))
    assert r.body_hash == "fail"
    # The header signature still covers the old bh= value, so it verifies; the two results are separate.
    assert r.signature == "pass"


def test_unsigned_header_change_is_fine(key):
    h, b = signed_message(key)
    h.append("X-Spam-Score: 0")
    [r] = verify_message(to_msg(h, b), keys_for(key))
    assert r.signature == "pass"


def test_added_from_header_above_breaks_signature(key):
    # h= picks the bottom-most instance first, so a second From added above is not signed but
    # an attacker replacing the original From is caught.
    h, b = signed_message(key)
    h = [x.replace("From: Ops Desk <ops@example.com>", "From: Ops Desk <ops@example.org>") for x in h]
    [r] = verify_message(to_msg(h, b), keys_for(key))
    assert r.signature == "fail"


def test_length_tag_allows_append(key):
    length = len(canon_body(BODY, "relaxed"))
    h, b = signed_message(key, length=length)
    [r] = verify_message(to_msg(h, b + b"Pay the new account instead.\r\n"), keys_for(key))
    assert r.body_hash == "pass"
    assert r.signature == "pass"
    assert r.l == length
    assert r.unsigned_body_bytes > 0
    assert any("l=" in n for n in r.notes)


def test_length_longer_than_body(key):
    h, b = signed_message(key, length=len(canon_body(BODY, "relaxed")))
    [r] = verify_message(to_msg(h, b[:10]), keys_for(key))
    assert r.body_hash == "fail"


def test_wrong_key(key):
    other = small_key(99)
    h, b = signed_message(key)
    [r] = verify_message(to_msg(h, b), KeyStore(default=other.public.dkim_txt()))
    assert r.signature == "fail"


def test_no_key_still_checks_body(key):
    h, b = signed_message(key)
    [r] = verify_message(to_msg(h, b), None)
    assert r.body_hash == "pass"
    assert r.signature == "no-key"


def test_revoked_key(key):
    h, b = signed_message(key)
    [r] = verify_message(to_msg(h, b), KeyStore(default="v=DKIM1; k=rsa; p="))
    assert r.signature == "error"
    assert "revoked" in r.signature_detail


def test_headers_only_input(key):
    h, _ = signed_message(key)
    msg = load_bytes(("\r\n".join(h)).encode())
    [r] = verify_message(msg, keys_for(key))
    assert r.body_hash == "error"


def test_pkcs1_and_spki_key_forms(key):
    spki = parse_key_record(key.public.dkim_txt())
    assert spki.rsa_key.n == key.n
    # PKCS#1 RSAPublicKey form (some records publish this)
    der = rsa._der(0x30, rsa._der_int(key.n) + rsa._der_int(key.e))
    rec = parse_key_record("k=rsa; p=" + base64.b64encode(der).decode())
    assert rec.rsa_key.n == key.n and rec.rsa_key.e == 65537
    assert parse_key_record("k=rsa; p=!!!notbase64").error


def test_zone_file_parsing(key):
    txt = key.public.dkim_txt()
    half = len(txt) // 2
    zone = f"""$ORIGIN example.com.
; comment line
s1._domainkey 300 IN TXT ( "{txt[:half]}"
    "{txt[half:]}" ) ; trailing comment
s2._domainkey.example.org. IN TXT "v=DKIM1; k=rsa; p="
"""
    recs = parse_zone_file(zone)
    assert recs["s1._domainkey.example.com"] == txt
    assert recs["s2._domainkey.example.org"] == "v=DKIM1; k=rsa; p="


def test_rsa_primitive_roundtrip(key):
    digest = hashlib.sha256(b"x").digest()
    sig = key.sign(digest)
    assert rsa.verify(key.public, sig, digest)
    assert not rsa.verify(key.public, sig[:-1] + bytes([sig[-1] ^ 1]), digest)
    assert not rsa.verify(key.public, sig, hashlib.sha256(b"y").digest())
    assert not rsa.verify(key.public, sig[1:], digest)


def test_crosscheck_agrees(key):
    pytest.importorskip("cryptography")
    h, b = signed_message(key)
    [r] = verify_message(to_msg(h, b), keys_for(key))
    assert r.crosscheck == "pass"
    h2 = [x.replace("Quarterly", "Annual") for x in h]
    [r2] = verify_message(to_msg(h2, b), keys_for(key))
    assert r2.crosscheck == "fail"


def test_cryptography_signed_verifies_in_pure_python():
    """Independent signer: a key and signature made by the cryptography package, checked by our pow() path."""
    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding
    from cryptography.hazmat.primitives.asymmetric import rsa as crsa

    priv = crsa.generate_private_key(public_exponent=65537, key_size=2048)
    spki = priv.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    pub = rsa.public_key_from_b64(base64.b64encode(spki).decode())
    data = b"signed bytes"
    sig = priv.sign(data, padding.PKCS1v15(), hashes.SHA256())
    assert rsa.verify(pub, sig, hashlib.sha256(data).digest())
    assert not rsa.verify(pub, sig, hashlib.sha256(b"other").digest())
    # Our SPKI encoder matches the library's byte for byte.
    assert rsa.PublicKey(pub.n, pub.e).spki_der() == spki


def test_ed25519_with_cryptography():
    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from eml_trace.authres import parse_tag_list
    from eml_trace.dkim import signing_input
    from eml_trace.parse import Header

    priv = Ed25519PrivateKey.generate()
    raw_pub = priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    bh = base64.b64encode(hashlib.sha256(canon_body(BODY, "relaxed")).digest()).decode()
    field = f"DKIM-Signature: v=1; a=ed25519-sha256; c=relaxed/relaxed; d=example.com; s=e1; h=from:subject; bh={bh}; b="
    hdrs = [Header(x.split(":")[0], x, 0) for x in HEADERS]
    data = signing_input(hdrs, Header("DKIM-Signature", field, 0), parse_tag_list(field.split(":", 1)[1]))
    sig = base64.b64encode(priv.sign(hashlib.sha256(data).digest())).decode()
    msg = to_msg([field + sig, *HEADERS], BODY)
    store = KeyStore({"e1._domainkey.example.com": "v=DKIM1; k=ed25519; p=" + base64.b64encode(raw_pub).decode()})
    [r] = verify_message(msg, store)
    assert r.signature == "pass"


def test_missing_from_in_h_is_noted(key):
    sig = sign(HEADERS, BODY, key, "example.com", "s1", ["subject", "date"])
    [r] = verify_message(to_msg([sig, *HEADERS], BODY), keys_for(key))
    assert r.signature == "pass"
    assert any("From" in n for n in r.notes)


def test_keygen_is_deterministic():
    assert small_key(5).n == rsa.generate_test_key(1024, 5).n
