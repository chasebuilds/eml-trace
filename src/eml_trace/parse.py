"""Load a message while keeping the raw header text intact.

DKIM needs the exact header bytes, so headers are split by hand here instead of
trusting the stdlib parser to round-trip them. The stdlib email package is still
used for MIME walking and RFC 2047 decoding.
"""

from __future__ import annotations

import email
import email.message
import re
from dataclasses import dataclass, field
from email import policy
from email.header import decode_header
from email.utils import getaddresses, parseaddr

_FOLD = re.compile(r"\r\n(?=[ \t])")


def _b2s(b: bytes) -> str:
    return b.decode("utf-8", "surrogateescape")


def s2b(s: str) -> bytes:
    return s.encode("utf-8", "surrogateescape")


def decode_words(value: str) -> str:
    """Decode RFC 2047 encoded words, falling back to the input on any error."""
    if "=?" not in value:
        return value
    try:
        parts = decode_header(value)
    except Exception:
        return value
    out: list[str] = []
    prev_encoded = False
    for chunk, charset in parts:
        if isinstance(chunk, str):
            text, encoded = chunk, False
        else:
            encoded = charset is not None
            try:
                text = chunk.decode(charset or "ascii", "replace")
            except LookupError:
                text = chunk.decode("latin-1", "replace")
        # decode_header drops the whitespace between an encoded word and plain text
        if out and not (prev_encoded and encoded) and not out[-1].endswith(" ") and not text.startswith(" "):
            text = " " + text
        out.append(text)
        prev_encoded = encoded
    return "".join(out).strip()


@dataclass
class Header:
    name: str
    raw: str  # "Name: value" exactly as received, CRLF folding kept, no trailing CRLF
    line: int  # 1-based line in the normalized source

    @property
    def value(self) -> str:
        """Raw value after the colon, folding kept."""
        return self.raw.split(":", 1)[1] if ":" in self.raw else ""

    @property
    def unfolded(self) -> str:
        return _FOLD.sub("", self.value).replace("\r\n", " ").strip()

    @property
    def decoded(self) -> str:
        return decode_words(self.unfolded)


@dataclass
class Address:
    display: str
    addr: str

    @property
    def domain(self) -> str:
        return domain_of(self.addr)


def domain_of(addr: str) -> str:
    addr = addr.strip().strip("<>").strip()
    if "@" not in addr:
        return ""
    return addr.rsplit("@", 1)[1].strip().strip(".").lower()


def parse_address(value: str) -> Address | None:
    if not value.strip():
        return None
    try:
        name, addr = parseaddr(value)
    except Exception:
        return None
    if not addr and not name:
        return None
    return Address(decode_words(name).strip(), addr.strip())


def parse_address_list(value: str) -> list[Address]:
    try:
        pairs = getaddresses([value])
    except Exception:
        return []
    return [Address(decode_words(n).strip(), a.strip()) for n, a in pairs if a or n]


@dataclass
class ParsedMessage:
    headers: list[Header]
    body: bytes  # CRLF line endings
    source_name: str = "message.eml"
    mime: email.message.Message | None = None
    notes: list[str] = field(default_factory=list)
    headers_only: bool = False

    def get_all(self, name: str) -> list[Header]:
        n = name.lower()
        return [h for h in self.headers if h.name.lower() == n]

    def get(self, name: str) -> Header | None:
        found = self.get_all(name)
        return found[0] if found else None

    def value(self, name: str) -> str:
        h = self.get(name)
        return h.decoded if h else ""

    def first_line_of(self, name: str) -> int | None:
        h = self.get(name)
        return h.line if h else None


def load_bytes(data: bytes, source_name: str = "message.eml") -> ParsedMessage:
    """Parse a message, a text export, or a block of pasted headers. Never raises."""
    notes: list[str] = []
    if data.startswith(b"\xef\xbb\xbf"):
        data = data[3:]
    text = data.replace(b"\r\n", b"\n").replace(b"\r", b"\n")
    lines = text.split(b"\n")
    start = 0
    while start < len(lines) and not lines[start].strip():
        start += 1
    if start < len(lines) and lines[start].startswith(b"From ") and b":" not in lines[start].split(b" ", 2)[1]:
        notes.append("Skipped an mbox 'From ' separator line.")
        start += 1

    headers: list[Header] = []
    cur: list[str] = []
    cur_line = 0
    body_start: int | None = None
    for i in range(start, len(lines)):
        raw = _b2s(lines[i])
        if raw == "" or (raw.strip() == "" and not cur):
            body_start = i + 1
            break
        if raw[:1] in (" ", "\t") and cur:
            cur.append(raw)
            continue
        if cur:
            headers.append(_make_header(cur, cur_line))
            cur = []
        if ":" in raw and re.match(r"^[!-9;-~][!-9;-~ \t]*:", raw):
            cur, cur_line = [raw], i + 1
        elif raw.strip() == "":
            body_start = i + 1
            break
        else:
            notes.append(f"Line {i + 1} is not a header field and was skipped.")
    if cur:
        headers.append(_make_header(cur, cur_line))

    if body_start is not None and body_start >= len(lines) - 1 and not any(lines[body_start:]):
        body_start = None  # only a trailing newline, no real separator
    headers_only = body_start is None
    body_lines = lines[body_start:] if body_start is not None else []
    body = b"\r\n".join(body_lines)
    if headers_only:
        notes.append("No header/body separator found; treating the input as headers only.")

    mime = None
    try:
        full = b"\r\n".join(s2b(h.raw) for h in headers) + b"\r\n\r\n" + body
        mime = email.message_from_bytes(full, policy=policy.compat32)
    except Exception as exc:  # malformed MIME should never stop header analysis
        notes.append(f"MIME parsing failed: {type(exc).__name__}")
    if not headers:
        notes.append("No header fields were found.")
    return ParsedMessage(headers, body, source_name, mime, notes, headers_only)


def _make_header(lines: list[str], line_no: int) -> Header:
    raw = "\r\n".join(lines)
    name = raw.split(":", 1)[0].strip()
    return Header(name, raw, line_no)


def load_path(path: str) -> ParsedMessage:
    import os

    with open(path, "rb") as fh:
        data = fh.read()
    return load_bytes(data, os.path.basename(path))
