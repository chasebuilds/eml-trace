"""Pure-Python RSA PKCS#1 v1.5 (RFC 8017) and a tiny DER reader/writer.

Only what DKIM needs: parse a public key from a DKIM p= value, verify a
signature with pow(), and (for the synthetic generator) make a throwaway key
and sign. Keys made here are TEST KEYS ONLY: they come from Python's random
module, which is not a cryptographic generator.
"""

from __future__ import annotations

import base64
import hmac
import random
from dataclasses import dataclass

DIGEST_INFO = {
    "sha256": bytes.fromhex("3031300d060960864801650304020105000420"),
    "sha1": bytes.fromhex("3021300906052b0e03021a05000414"),
}
RSA_OID = bytes.fromhex("2a864886f70d010101")


# DER


def _read_tlv(data: bytes, pos: int) -> tuple[int, bytes, int]:
    tag = data[pos]
    length = data[pos + 1]
    pos += 2
    if length & 0x80:
        n = length & 0x7F
        if n == 0 or n > 4:
            raise ValueError("bad DER length")
        length = int.from_bytes(data[pos:pos + n], "big")
        pos += n
    if pos + length > len(data):
        raise ValueError("truncated DER")
    return tag, data[pos:pos + length], pos + length


def _int_from(content: bytes) -> int:
    return int.from_bytes(content, "big")


def _parse_rsa_public(der: bytes) -> tuple[int, int]:
    tag, body, _ = _read_tlv(der, 0)
    if tag != 0x30:
        raise ValueError("not a SEQUENCE")
    t1, c1, p = _read_tlv(body, 0)
    if t1 == 0x02:  # PKCS#1 RSAPublicKey: SEQUENCE { n, e }
        t2, c2, _ = _read_tlv(body, p)
        if t2 != 0x02:
            raise ValueError("bad RSAPublicKey")
        return _int_from(c1), _int_from(c2)
    if t1 != 0x30:  # SubjectPublicKeyInfo: SEQUENCE { AlgorithmIdentifier, BIT STRING }
        raise ValueError("unknown key structure")
    _, oid, _ = _read_tlv(c1, 0)
    if oid != RSA_OID:
        raise ValueError("not an RSA key")
    t2, bits, _ = _read_tlv(body, p)
    if t2 != 0x03 or not bits or bits[0] != 0:
        raise ValueError("bad BIT STRING")
    return _parse_rsa_public(bits[1:])


def _der(tag: int, content: bytes) -> bytes:
    n = len(content)
    if n < 0x80:
        return bytes([tag, n]) + content
    lb = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(lb)]) + lb + content


def _der_int(v: int) -> bytes:
    b = v.to_bytes(v.bit_length() // 8 + 1, "big")
    return _der(0x02, b)


@dataclass
class PublicKey:
    n: int
    e: int

    @property
    def bits(self) -> int:
        return self.n.bit_length()

    def spki_der(self) -> bytes:
        rsapub = _der(0x30, _der_int(self.n) + _der_int(self.e))
        alg = _der(0x30, _der(0x06, RSA_OID) + b"\x05\x00")
        return _der(0x30, alg + _der(0x03, b"\x00" + rsapub))

    def dkim_txt(self) -> str:
        return "v=DKIM1; k=rsa; p=" + base64.b64encode(self.spki_der()).decode()


def public_key_from_b64(p: str) -> PublicKey:
    der = base64.b64decode(p + "=" * (-len(p) % 4), validate=False)
    n, e = _parse_rsa_public(der)
    return PublicKey(n, e)


def _emsa(digest: bytes, hash_name: str, k: int) -> bytes:
    t = DIGEST_INFO[hash_name] + digest
    if k < len(t) + 11:
        raise ValueError("key too short for digest")
    return b"\x00\x01" + b"\xff" * (k - len(t) - 3) + b"\x00" + t


def verify(pub: PublicKey, signature: bytes, digest: bytes, hash_name: str = "sha256") -> bool:
    k = (pub.n.bit_length() + 7) // 8
    if len(signature) != k:
        return False
    s = int.from_bytes(signature, "big")
    if s >= pub.n:
        return False
    em = pow(s, pub.e, pub.n).to_bytes(k, "big")
    try:
        expected = _emsa(digest, hash_name, k)
    except ValueError:
        return False
    return hmac.compare_digest(em, expected)


# Test-key generation and signing (generator only)

_SMALL_PRIMES = [p for p in range(3, 2000, 2) if all(p % q for q in range(3, int(p ** 0.5) + 1, 2))]


def _probably_prime(n: int, rng: random.Random, rounds: int = 24) -> bool:
    if n < 2:
        return False
    for p in _SMALL_PRIMES:
        if n % p == 0:
            return n == p
    d, r = n - 1, 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for _ in range(rounds):
        a = rng.randrange(2, n - 2)
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def _prime(bits: int, rng: random.Random, e: int) -> int:
    while True:
        c = rng.getrandbits(bits) | (1 << (bits - 1)) | (1 << (bits - 2)) | 1
        if c % e != 1 and _probably_prime(c, rng):
            return c


@dataclass
class SyntheticKey:
    """TEST KEY, never use. Generated in memory from a seeded non-crypto RNG."""

    n: int
    e: int
    d: int

    @property
    def public(self) -> PublicKey:
        return PublicKey(self.n, self.e)

    def sign(self, digest: bytes, hash_name: str = "sha256") -> bytes:
        k = (self.n.bit_length() + 7) // 8
        m = int.from_bytes(_emsa(digest, hash_name, k), "big")
        return pow(m, self.d, self.n).to_bytes(k, "big")


def generate_test_key(bits: int = 2048, seed: int | None = None) -> SyntheticKey:
    rng = random.Random(seed)
    e = 65537
    while True:
        p = _prime(bits // 2, rng, e)
        q = _prime(bits - bits // 2, rng, e)
        if p == q:
            continue
        n = p * q
        if n.bit_length() != bits:
            continue
        from math import lcm

        d = pow(e, -1, lcm(p - 1, q - 1))
        return SyntheticKey(n, e, d)
