"""Body inspection: MIME parts, attachments and links. Links are extracted, never fetched."""

from __future__ import annotations

import contextlib
import re
from dataclasses import dataclass, field
from html.parser import HTMLParser
from urllib.parse import urlsplit

from .parse import ParsedMessage, decode_words


@dataclass
class Link:
    href: str
    text: str
    host: str
    source: str  # html or text


@dataclass
class Part:
    content_type: str
    cte: str
    filename: str
    disposition: str
    size: int


@dataclass
class Content:
    parts: list[Part] = field(default_factory=list)
    links: list[Link] = field(default_factory=list)
    attachments: list[Part] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "parts": [p.__dict__ for p in self.parts],
            "attachments": [p.__dict__ for p in self.attachments],
            "links": [link.__dict__ for link in self.links],
            "notes": self.notes,
        }


class _LinkParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links: list[tuple[str, str]] = []
        self._href: str | None = None
        self._text: list[str] = []

    def handle_starttag(self, tag, attrs):
        if tag.lower() == "a":
            if self._href is not None:
                self._close()
            self._href = next((v or "" for k, v in attrs if k.lower() == "href"), None)
            self._text = []

    def handle_endtag(self, tag):
        if tag.lower() == "a" and self._href is not None:
            self._close()

    def handle_data(self, data):
        if self._href is not None:
            self._text.append(data)

    def _close(self):
        self.links.append((self._href or "", re.sub(r"\s+", " ", "".join(self._text)).strip()))
        self._href = None

    def close(self):
        super().close()
        if self._href is not None:
            self._close()


_URL = re.compile(r"\bhttps?://[^\s<>\"')\]]+", re.I)


def host_of(url: str) -> str:
    try:
        u = url.strip()
        if not re.match(r"^[a-z][a-z0-9+.-]*:", u, re.I):
            u = "http://" + u
        return (urlsplit(u).hostname or "").lower().strip(".")
    except Exception:
        return ""


def _decode_payload(part) -> str:
    try:
        data = part.get_payload(decode=True)
    except Exception:
        return ""
    if not isinstance(data, bytes):
        return ""
    charset = part.get_content_charset() or "utf-8"
    try:
        return data.decode(charset, "replace")
    except LookupError:
        return data.decode("latin-1", "replace")


MAX_PARTS = 500


def _raw_filename(part) -> str:
    """Read filename= / name= directly so raw UTF-8 (and bidi tricks in it) survive."""
    raw_items = {k.lower(): v for k, v in reversed(list(part.raw_items()))}
    for hdr, key in (("content-disposition", "filename"), ("content-type", "name")):
        raw = raw_items.get(hdr)
        if not isinstance(raw, str):
            continue
        with contextlib.suppress(UnicodeError):
            raw = raw.encode("utf-8", "surrogateescape").decode("utf-8")
        m = re.search(rf'\b{key}\s*=\s*"([^"]*)"|\b{key}\s*=\s*([^;\s]+)', raw, re.I)
        if m:
            return m.group(1) if m.group(1) is not None else m.group(2)
    return ""


def inspect(msg: ParsedMessage) -> Content:
    c = Content()
    if msg.mime is None or msg.headers_only:
        return c
    try:
        walker = list(msg.mime.walk())[:MAX_PARTS]
    except Exception as exc:
        c.notes.append(f"MIME walk failed: {type(exc).__name__}")
        return c
    for part in walker:
        try:
            if part.is_multipart():
                continue
            ctype = (part.get_content_type() or "text/plain").lower()
            cte = str(part.get("Content-Transfer-Encoding", "7bit")).strip().lower()
            fname = _raw_filename(part) or part.get_filename() or ""
            fname = decode_words(str(fname)) if fname else ""
            disp = str(part.get("Content-Disposition", "")).split(";")[0].strip().lower()
            payload = part.get_payload()
            size = len(payload) if isinstance(payload, str) else 0
            p = Part(ctype, cte, fname, disp, size)
            c.parts.append(p)
            if fname or disp == "attachment":
                c.attachments.append(p)
                continue
            if ctype == "text/html":
                lp = _LinkParser()
                try:
                    lp.feed(_decode_payload(part))
                    lp.close()
                except Exception:
                    c.notes.append("HTML part could not be fully parsed for links.")
                for href, text in lp.links:
                    c.links.append(Link(href, text, host_of(href), "html"))
            elif ctype == "text/plain":
                for url in _URL.findall(_decode_payload(part)):
                    c.links.append(Link(url, "", host_of(url), "text"))
        except Exception as exc:  # one broken part must not hide the rest
            c.notes.append(f"A MIME part could not be read: {type(exc).__name__}")
    return c
