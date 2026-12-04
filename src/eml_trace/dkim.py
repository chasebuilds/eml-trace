"""Offline DKIM verification (RFC 6376) with keys the user supplies.

The body-hash (bh=) check needs no key. The signature check needs the
selector's public key, passed as a DKIM TXT value or read from a local zone
file. Nothing is fetched from DNS.
"""

from __future__ import annotations

import base64
import hashlib
import re
from dataclasses import dataclass, field

from . import rsa
from .authres import parse_tag_list
from .domains import is_under
from .parse import Header, ParsedMessage, s2b

_WSP_RUN = re.compile(r"[ \t]+")
_WSP_RUN_B = re.compile(rb"[ \t]+")


# Canonicalization (RFC 6376 section 3.4)


def canon_header(raw: str, mode: str) -> str:
    """Canonicalize one header field. Returns the field with a trailing CRLF."""
    if mode == "simple":
        return raw + "\r\n"
    name, _, value = raw.partition(":")
    value = value.replace("\r\n", "")
    value = _WSP_RUN.sub(" ", value).strip(" \t")
    return name.strip(" \t").lower() + ":" + value + "\r\n"


def canon_body(body: bytes, mode: str) -> bytes:
    body = body.replace(b"\r\n", b"\n").replace(b"\r", b"\n").replace(b"\n", b"\r\n")
    if mode == "simple":
        if not body.endswith(b"\r\n"):
            body += b"\r\n"
        while body.endswith(b"\r\n\r\n"):
            body = body[:-2]
        return body
    if not body:
        return b""
    lines = [_WSP_RUN_B.sub(b" ", ln).rstrip(b" \t") for ln in body.split(b"\r\n")]
    joined = b"\r\n".join(lines).rstrip(b"\r\n")
    return joined + b"\r\n" if joined else b""


def parse_c(c: str | None) -> tuple[str, str]:
    parts = (c or "simple/simple").lower().split("/")
    header = parts[0].strip() or "simple"
    body = parts[1].strip() if len(parts) > 1 and parts[1].strip() else "simple"
    return header, body


def strip_b_value(raw: str) -> str:
    """Empty the b= tag value of a raw DKIM-Signature field, keeping everything else."""
    name, sep, value = raw.partition(":")
    out = []
    for seg in value.split(";"):
        m = re.match(r"^(\s*b\s*=)", seg)
        out.append(m.group(1) if m else seg)
    return name + sep + ";".join(out)


def select_headers(headers: list[Header], names: list[str], exclude: Header | None = None) -> list[Header | None]:
    """Pick header instances bottom-up, as RFC 6376 section 5.4.2 describes."""
    used: set[int] = set()
    picked: list[Header | None] = []
    for name in names:
        n = name.strip().lower()
        found = None
        for idx in range(len(headers) - 1, -1, -1):
            h = headers[idx]
            if idx in used or h is exclude or h.name.lower() != n:
                continue
            found = h
            used.add(idx)
            break
        picked.append(found)
    return picked


def signing_input(headers: list[Header], sig: Header, tags: dict[str, str]) -> bytes:
    hmode, _ = parse_c(tags.get("c"))
    names = [n for n in tags.get("h", "").split(":") if n.strip()]
    data = "".join(canon_header(h.raw, hmode) for h in select_headers(headers, names, sig) if h)
    data += canon_header(strip_b_value(sig.raw), hmode)[:-2]
    return s2b(data)


# Keys


@dataclass
class KeyRecord:
    raw: str
    k: str = "rsa"
    p: str = ""
    flags: str = ""
    hashes: str = ""
    error: str | None = None
    rsa_key: rsa.PublicKey | None = None
    ed25519_key: bytes | None = None


def parse_key_record(txt: str) -> KeyRecord:
    tags = parse_tag_list(txt)
    rec = KeyRecord(raw=txt, k=tags.get("k", "rsa").lower(), p=tags.get("p", ""), flags=tags.get("t", ""),
                    hashes=tags.get("h", ""))
    if "p" not in tags:
        rec.error = "key record has no p= tag"
    elif not rec.p:
        rec.error = "key revoked (empty p=)"
    else:
        try:
            if rec.k == "rsa":
                rec.rsa_key = rsa.public_key_from_b64(rec.p)
            elif rec.k == "ed25519":
                rec.ed25519_key = base64.b64decode(rec.p + "=" * (-len(rec.p) % 4))
            else:
                rec.error = f"unsupported key type k={rec.k}"
        except Exception as exc:
            rec.error = f"could not decode p=: {exc}"
    return rec


def parse_zone_file(text: str) -> dict[str, str]:
    """Read TXT records for *._domainkey names from a simple zone file.

    Handles $ORIGIN, parenthesised multi-line records and multi-string TXT data.
    It is a small reader for this purpose, not a full RFC 1035 parser.
    """
    records: dict[str, str] = {}
    origin = ""
    buf, depth = "", 0
    for raw_line in text.splitlines():
        line = _strip_zone_comment(raw_line)
        if not line.strip() and not depth:
            continue
        if line.strip().upper().startswith("$ORIGIN"):
            origin = line.split()[1].rstrip(".").lower()
            continue
        buf += " " + line
        depth += line.count("(") - line.count(")")
        if depth > 0:
            continue
        depth = 0
        rec, buf = buf.strip(), ""
        m = re.match(r'^(\S+)\s+(?:\d+\s+)?(?:IN\s+)?(?:\d+\s+)?TXT\s+(.*)$', rec, re.I)
        if not m:
            continue
        name = m.group(1)
        name = name.rstrip(".").lower() if name.endswith(".") or not origin else f"{name}.{origin}".lower()
        strings = re.findall(r'"((?:[^"\\]|\\.)*)"', m.group(2))
        records[name] = "".join(strings)
    return records


def _strip_zone_comment(line: str) -> str:
    quoted = False
    for i, ch in enumerate(line):
        if ch == '"':
            quoted = not quoted
        elif ch == ";" and not quoted:
            return line[:i]
    return line


class KeyStore:
    def __init__(self, records: dict[str, str] | None = None, default: str | None = None):
        self.records = {k.lower(): v for k, v in (records or {}).items()}
        self.default = default

    def lookup(self, selector: str, domain: str) -> tuple[str | None, str]:
        name = f"{selector}._domainkey.{domain}".lower()
        if name in self.records:
            return self.records[name], f"zone file record {name}"
        if self.default:
            return self.default, "--dkim-key value"
        return None, "no key supplied"

    def __bool__(self) -> bool:
        return bool(self.records or self.default)


# Verification


@dataclass
class DkimResult:
    index: int
    line: int
    d: str = ""
    s: str = ""
    a: str = ""
    c: str = ""
    h: list[str] = field(default_factory=list)
    i: str = ""
    l: int | None = None  # noqa: E741  (tag name from RFC 6376)
    body_hash: str = "not checked"  # pass, fail, error
    body_hash_detail: str = ""
    signature: str = "not checked"  # pass, fail, no-key, unsupported, error
    signature_detail: str = ""
    key_source: str = ""
    key_bits: int | None = None
    crosscheck: str = "not run"
    unsigned_body_bytes: int = 0
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {k: getattr(self, k) for k in (
            "index", "line", "d", "s", "a", "c", "h", "i", "l", "body_hash", "body_hash_detail", "signature",
            "signature_detail", "key_source", "key_bits", "crosscheck", "unsigned_body_bytes", "notes")}


def _crosscheck_rsa(pub: rsa.PublicKey, sig: bytes, data: bytes, hash_name: str) -> str:
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import padding
        from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicNumbers
    except ImportError:
        return "not run (cryptography not installed)"
    try:
        key = RSAPublicNumbers(pub.e, pub.n).public_key()
        algo = hashes.SHA256() if hash_name == "sha256" else hashes.SHA1()
        key.verify(sig, data, padding.PKCS1v15(), algo)
        return "pass"
    except InvalidSignature:
        return "fail"
    except Exception as exc:
        return f"error ({type(exc).__name__})"


def _verify_ed25519(raw_key: bytes, sig: bytes, data: bytes) -> str:
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError:
        return "unsupported"
    try:
        Ed25519PublicKey.from_public_bytes(raw_key).verify(sig, hashlib.sha256(data).digest())
        return "pass"
    except InvalidSignature:
        return "fail"
    except Exception:
        return "error"


def verify_one(msg: ParsedMessage, sig: Header, index: int, keys: KeyStore | None = None) -> DkimResult:
    tags = parse_tag_list(sig.unfolded)
    r = DkimResult(index=index, line=sig.line, d=tags.get("d", "").lower(), s=tags.get("s", ""),
                   a=tags.get("a", "").lower(), c=tags.get("c", "simple/simple"),
                   h=[x.strip().lower() for x in tags.get("h", "").split(":") if x.strip()], i=tags.get("i", ""))
    for req in ("v", "a", "b", "bh", "d", "h", "s"):
        if req not in tags:
            r.notes.append(f"required tag {req}= is missing")
    if "from" not in r.h:
        r.notes.append("h= does not cover From, so the signature does not protect the visible sender")
    if r.i and not is_under(r.i.rsplit("@", 1)[-1], r.d):
        r.notes.append("i= domain is not under d=")
    if r.a == "rsa-sha1":
        r.notes.append("rsa-sha1 is obsolete (RFC 8301) and should not be trusted")
    if "x" in tags and "t" in tags and tags["x"].isdigit() and tags["t"].isdigit() and int(tags["x"]) < int(tags["t"]):
        r.notes.append("x= expiry is before t= signing time")
    hname = "sha1" if r.a.endswith("sha1") else "sha256"
    _, bmode = parse_c(tags.get("c"))

    if msg.headers_only:
        r.body_hash, r.body_hash_detail = "error", "no body in the input (headers only)"
    else:
        body = canon_body(msg.body, bmode)
        if "l" in tags:
            try:
                r.l = int(tags["l"])
            except ValueError:
                r.notes.append("l= is not a number")
        if r.l is not None:
            r.unsigned_body_bytes = max(0, len(body) - r.l)
            r.notes.append(
                f"l={r.l}: only the first {r.l} bytes of the body are signed; {r.unsigned_body_bytes} bytes after "
                "that could have been added by anyone in transit")
            if r.l > len(body):
                r.body_hash, r.body_hash_detail = "fail", f"l={r.l} is longer than the {len(body)}-byte body"
            body = body[: r.l]
        if r.body_hash == "not checked":
            digest = hashlib.new(hname, body).digest()
            computed = base64.b64encode(digest).decode()
            try:
                claimed = base64.b64decode(tags.get("bh", "") + "=" * (-len(tags.get("bh", "")) % 4))
            except Exception:
                claimed = b""
            ok = claimed == digest
            r.body_hash = "pass" if ok else "fail"
            r.body_hash_detail = ("body hash matches bh=" if ok else
                                  f"computed {computed}, header says {tags.get('bh', '')}: the body changed after signing")

    key_txt, source = (keys.lookup(r.s, r.d) if keys else (None, "no key supplied"))
    r.key_source = source
    if key_txt is None:
        r.signature, r.signature_detail = "no-key", "pass --dkim-key or --zone to check the signature"
        return r
    rec = parse_key_record(key_txt)
    if rec.error:
        r.signature, r.signature_detail = "error", rec.error
        return r
    try:
        sigbytes = base64.b64decode(tags.get("b", "") + "=" * (-len(tags.get("b", "")) % 4))
    except Exception:
        r.signature, r.signature_detail = "error", "b= is not valid base64"
        return r
    data = signing_input(msg.headers, sig, tags)
    if r.a in ("rsa-sha256", "rsa-sha1") and rec.rsa_key:
        r.key_bits = rec.rsa_key.bits
        if r.key_bits < 1024:
            r.notes.append(f"{r.key_bits}-bit key is below the RFC 8301 minimum of 1024 bits")
        ok = rsa.verify(rec.rsa_key, sigbytes, hashlib.new(hname, data).digest(), hname)
        r.signature = "pass" if ok else "fail"
        r.signature_detail = ("RSA PKCS#1 v1.5 signature verified (pure Python)" if ok else
                              "RSA signature does not verify: a signed header changed, or the key is wrong")
        r.crosscheck = _crosscheck_rsa(rec.rsa_key, sigbytes, data, hname)
        if r.crosscheck in ("pass", "fail") and (r.crosscheck == "pass") != ok:
            r.notes.append("pure-Python result and cryptography cross-check DISAGREE")
    elif r.a == "ed25519-sha256" and rec.ed25519_key:
        r.signature = _verify_ed25519(rec.ed25519_key, sigbytes, data)
        r.signature_detail = "Ed25519 via the optional cryptography package"
        if r.signature == "unsupported":
            r.signature_detail = "Ed25519 needs the optional cryptography package"
    else:
        r.signature, r.signature_detail = "unsupported", f"algorithm {r.a or '?'} with key type {rec.k}"
    return r


def verify_message(msg: ParsedMessage, keys: KeyStore | None = None) -> list[DkimResult]:
    return [verify_one(msg, h, n, keys) for n, h in enumerate(msg.get_all("DKIM-Signature"), start=1)]


# Signing (used by the synthetic generator and tests)


def sign(raw_headers: list[str], body: bytes, key: rsa.SyntheticKey, domain: str, selector: str,
         signed: list[str], canon: str = "relaxed/relaxed", length: int | None = None,
         timestamp: int | None = None) -> str:
    """Return a DKIM-Signature field ("DKIM-Signature: ...") for the given message parts."""
    _, bmode = parse_c(canon)
    cbody = canon_body(body, bmode)
    if length is not None:
        cbody = cbody[:length]
    bh = base64.b64encode(hashlib.sha256(cbody).digest()).decode()
    tags = ["v=1", "a=rsa-sha256", f"c={canon}", f"d={domain}", f"s={selector}"]
    if timestamp is not None:
        tags.append(f"t={timestamp}")
    if length is not None:
        tags.append(f"l={length}")
    tags += [f"h={':'.join(signed)}", f"bh={bh}", "b="]
    field_ = "DKIM-Signature: " + "; ".join(tags)
    hdrs = [Header(r.split(":", 1)[0].strip(), r, 0) for r in raw_headers]
    sig_h = Header("DKIM-Signature", field_, 0)
    data = signing_input(hdrs, sig_h, parse_tag_list(field_.split(":", 1)[1]))
    b = base64.b64encode(key.sign(hashlib.sha256(data).digest())).decode()
    folded = "\r\n\t".join(b[i:i + 64] for i in range(0, len(b), 64))
    return field_ + folded
