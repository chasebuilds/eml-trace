"""Synthetic .eml generator for tests, the eval corpus and demos.

Every name, address and IP is a placeholder: example.com/.net/.org domains
(RFC 2606), documentation IP ranges (RFC 5737, RFC 3849) and loopback. DKIM
signatures use a TEST KEY generated in memory at run time from a seeded
non-cryptographic RNG. The private key is never written to disk; only the
public key goes into the zone file next to the corpus.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import random
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta, timezone
from email.utils import format_datetime

from . import dkim, rsa

RECEIVER = "mx1.example.net"
RCPT = "reader@example.net"
PROTECTED = ("billing.example.com", "accounts.example.org", "support.example.net")
FREEMAIL_EXTRA = ("webmail.example.org",)
SIGNED = ["from", "to", "subject", "date", "message-id", "mime-version", "content-type", "reply-to"]
CLASSES = ("benign", "spoof", "lookalike", "tampered")


@dataclass
class Sample:
    name: str
    label: str
    variant: str
    data: bytes


class KeyRing:
    """One TEST KEY per run, published under several selector names in a zone file."""

    def __init__(self, seed: int = 1, bits: int = 2048):
        self.key = rsa.generate_test_key(bits, seed)
        self.records: dict[str, str] = {}

    def selector(self, selector: str, domain: str) -> rsa.SyntheticKey:
        self.records[f"{selector}._domainkey.{domain}"] = self.key.public.dkim_txt()
        return self.key

    def zone_text(self) -> str:
        lines = ["; Public DKIM keys for the synthetic eml-trace corpus.",
                 "; TEST KEY, never use: generated at run time from a seeded non-crypto RNG.",
                 "; The matching private key was never saved."]
        for name, txt in sorted(self.records.items()):
            chunks = [txt[i:i + 200] for i in range(0, len(txt), 200)]
            lines.append(f"{name}. 300 IN TXT ( " + " ".join(f'"{c}"' for c in chunks) + " )")
        return "\n".join(lines) + "\n"


class Mail:
    def __init__(self):
        self.headers: list[str] = []
        self.body = b""

    def add(self, name: str, value: str) -> None:
        self.headers.append(f"{name}: {value}")

    def prepend(self, name: str, value: str) -> None:
        self.headers.insert(0, f"{name}: {value}")

    def replace(self, name: str, value: str) -> None:
        for i, h in enumerate(self.headers):
            if h.split(":", 1)[0].lower() == name.lower():
                self.headers[i] = f"{name}: {value}"
                return
        self.add(name, value)

    def sign(self, ring: KeyRing, domain: str, selector: str, length: int | None = None,
             canon: str = "relaxed/relaxed") -> str:
        key = ring.selector(selector, domain)
        present = {h.split(":", 1)[0].strip().lower() for h in self.headers}
        names = [n for n in SIGNED if n in present]
        field = dkim.sign(self.headers, self.body, key, domain, selector, names, canon, length)
        self.headers.insert(0, field)
        return field.split("b=")[-1].replace("\r\n\t", "")[:8]

    def to_bytes(self) -> bytes:
        return ("\r\n".join(self.headers) + "\r\n\r\n").encode("utf-8") + self.body


def _fmt(dt: datetime, style: int = 0) -> str:
    if style == 1:
        return dt.astimezone(timezone(timedelta(hours=-8))).strftime("%a, %d %b %Y %H:%M:%S -0800 (PST)")
    if style == 2:
        return dt.strftime("%d %b %Y %H:%M:%S GMT")
    return format_datetime(dt)


def _id(rng: random.Random, n: int = 10) -> str:
    return "".join(rng.choice("ABCDEFGHJKLMNPQRSTUVWXYZ0123456789") for _ in range(n))


def _text(m: Mail, text: str) -> None:
    m.add("MIME-Version", "1.0")
    m.add("Content-Type", 'text/plain; charset="utf-8"')
    m.add("Content-Transfer-Encoding", "7bit")
    m.body = text.replace("\n", "\r\n").encode()


def _alt(m: Mail, text: str, html: str, boundary: str) -> None:
    m.add("MIME-Version", "1.0")
    m.add("Content-Type", f'multipart/alternative; boundary="{boundary}"')
    parts = (f"--{boundary}\r\nContent-Type: text/plain; charset=\"utf-8\"\r\n\r\n{text}\r\n"
             f"--{boundary}\r\nContent-Type: text/html; charset=\"utf-8\"\r\n\r\n{html}\r\n--{boundary}--\r\n")
    m.body = parts.replace("\r\n", "\n").replace("\n", "\r\n").encode()


def _html_b64(m: Mail, html: str) -> None:
    m.add("MIME-Version", "1.0")
    m.add("Content-Type", 'text/html; charset="utf-8"')
    m.add("Content-Transfer-Encoding", "base64")
    enc = base64.b64encode(html.encode()).decode()
    m.body = ("\r\n".join(enc[i:i + 76] for i in range(0, len(enc), 76)) + "\r\n").encode()


def _mixed(m: Mail, text: str, filename: str, ctype: str, boundary: str) -> None:
    m.add("MIME-Version", "1.0")
    m.add("Content-Type", f'multipart/mixed; boundary="{boundary}"')
    payload = base64.b64encode(b"synthetic attachment bytes for eml-trace tests\n").decode()
    body = (f"--{boundary}\r\nContent-Type: text/plain; charset=\"utf-8\"\r\n\r\n{text}\r\n"
            f"--{boundary}\r\nContent-Type: {ctype}; name=\"{filename}\"\r\n"
            f"Content-Disposition: attachment; filename=\"{filename}\"\r\nContent-Transfer-Encoding: base64\r\n\r\n"
            f"{payload}\r\n--{boundary}--\r\n")
    m.body = body.replace("\r\n", "\n").replace("\n", "\r\n").encode()


def _ar(spf: str, mailfrom: str, from_dom: str, dkims: list[tuple[str, str, str]], dmarc: str,
        policy: str = "reject", arc: str | None = None) -> str:
    parts = [RECEIVER, f"spf={spf} smtp.mailfrom={mailfrom}"]
    if not dkims:
        parts.append("dkim=none")
    for result, d, b8 in dkims:
        parts.append(f"dkim={result} header.d={d} header.s=s1 header.b={b8}")
    if arc:
        parts.append(f"arc={arc}")
    parts.append(f"dmarc={dmarc} (p={policy} dis=none) header.from={from_dom}")
    return ";\r\n\t".join(parts)


def _receive(m: Mail, rng: random.Random, t: datetime, helo: str, rdns: str, ip: str) -> datetime:
    t1 = t + timedelta(seconds=rng.randint(1, 20))
    m.prepend("Received", f"from {helo} ({rdns} [{ip}])\r\n\tby {RECEIVER} (Postfix) with ESMTPS id {_id(rng)}\r\n"
                          f"\tfor <{RCPT}>; {_fmt(t1, rng.choice([0, 0, 1]))}")
    t2 = t1 + timedelta(seconds=rng.randint(0, 3))
    m.prepend("Received", f"from {RECEIVER} ({RECEIVER} [2001:db8::25])\r\n\tby store.example.net with LMTP id "
                          f"{_id(rng)}; {_fmt(t2)}")
    return t2


def _submit(m: Mail, rng: random.Random, t: datetime, host: str) -> datetime:
    m.prepend("Received", f"from [127.0.0.1] (localhost [127.0.0.1])\r\n\tby {host} with ESMTPSA id {_id(rng)};"
                          f" {_fmt(t, rng.choice([0, 2]))}")
    return t


def _ip(rng: random.Random) -> str:
    return rng.choice(["192.0.2.", "198.51.100.", "203.0.113."]) + str(rng.randint(10, 250))


def _punycode_label(label: str) -> str:
    return "xn--" + label.encode("punycode").decode("ascii")


def _base(rng: random.Random, i: int) -> datetime:
    return datetime(2026, 3, 2, 8, 0, tzinfo=UTC) + timedelta(days=i % 20, minutes=rng.randint(0, 600))


def _headers(m: Mail, rng: random.Random, frm: str, subject: str, t: datetime, mid_dom: str,
             reply_to: str | None = None, mailer: str | None = None) -> None:
    m.add("From", frm)
    m.add("To", f"<{RCPT}>")
    m.add("Subject", subject)
    m.add("Date", _fmt(t))
    m.add("Message-ID", f"<{_id(rng, 16).lower()}@{mid_dom}>")
    if reply_to:
        m.add("Reply-To", reply_to)
    if mailer:
        m.add("X-Mailer", mailer)


# Benign


def benign(rng: random.Random, ring: KeyRing, i: int) -> tuple[str, Mail]:
    variant = ["newsletter", "personal", "transactional", "forwarded-arc", "freemail-personal",
               "forwarded-no-arc"][i % 6]
    m, t = Mail(), _base(rng, i)
    if variant == "newsletter":
        dom = "news.example.com"
        _headers(m, rng, f"Example Weekly <digest@{dom}>", f"This week: issue {i}", t, dom)
        m.add("List-Unsubscribe", f"<https://news.example.com/u/{_id(rng)}>")
        _alt(m, "Read the issue at https://news.example.com/issue\n",
             f'<p>Hello reader</p><a href="https://news.example.com/issue/{i}">news.example.com/issue</a>'
             f'<a href="https://news.example.com/u">Unsubscribe</a>', f"b{_id(rng, 6)}")
        b8 = m.sign(ring, "example.com", "s1")
        rp = "bounces.example.org"
        _submit(m, rng, t, "out1.example.org")
        _receive(m, rng, t, "out1.example.org", "out1.example.org", _ip(rng))
        m.prepend("Authentication-Results", _ar("pass", f"b-{i}@{rp}", dom, [("pass", "example.com", b8)], "pass"))
        m.prepend("Return-Path", f"<b-{i}@{rp}>")
    elif variant in ("personal", "transactional"):
        dom = "example.org" if variant == "personal" else "shop.example.com"
        frm = "Reader Two <reader2@example.org>" if variant == "personal" else f"Order Desk <orders@{dom}>"
        _headers(m, rng, frm, "Lunch on Friday?" if variant == "personal" else f"Your receipt #{1000 + i}", t, dom)
        if variant == "personal":
            _text(m, "Are we still on for Friday?\n\nSee you there.\n")
        else:
            _mixed(m, "Thanks for your order. Receipt attached.\n", f"receipt-{1000 + i}.pdf", "application/pdf",
                   f"m{_id(rng, 6)}")
        b8 = m.sign(ring, dom, "s1")
        host = f"smtp.{dom}"
        _submit(m, rng, t, host)
        _receive(m, rng, t, host, host, _ip(rng))
        m.prepend("Authentication-Results", _ar("pass", f"sender@{dom}", dom, [("pass", dom, b8)], "pass"))
        m.prepend("Return-Path", f"<sender@{dom}>")
    elif variant == "freemail-personal":
        dom = "webmail.example.org"
        _headers(m, rng, f"Reader Three <reader3@{dom}>", "Photos from the weekend", t, dom)
        _text(m, "Here are the photos: https://photos.example.org/album/123\n")
        b8 = m.sign(ring, dom, "s1")
        _submit(m, rng, t, f"smtp.{dom}")
        _receive(m, rng, t, f"smtp.{dom}", f"smtp.{dom}", _ip(rng))
        m.prepend("Authentication-Results", _ar("pass", f"reader3@{dom}", dom, [("pass", dom, b8)], "pass"))
        m.prepend("Return-Path", f"<reader3@{dom}>")
    else:
        # Mailing-list forward: the list appends a footer, which breaks the author's body hash.
        dom = "example.org"
        _headers(m, rng, f"Garden Club <club@{dom}>", f"[club] Meeting notes {i}", t, dom)
        _text(m, "Notes from the meeting are below.\n\nNext meeting in two weeks.\n")
        b8 = m.sign(ring, dom, "s1")
        _submit(m, rng, t, f"smtp.{dom}")
        t1 = t + timedelta(seconds=rng.randint(2, 30))
        m.prepend("Received", f"from smtp.{dom} (smtp.{dom} [{_ip(rng)}])\r\n\tby lists.example.net with ESMTPS id "
                              f"{_id(rng)}; {_fmt(t1)}")
        m.body += b"--\r\nYou are subscribed to club@lists.example.net\r\n"
        list_b8 = m.sign(ring, "lists.example.net", "s1")
        if variant == "forwarded-arc":
            aar = f"i=1; lists.example.net; spf=pass smtp.mailfrom={dom};\r\n\tdkim=pass header.d={dom}; dmarc=pass header.from={dom}"
            fake_sig = base64.b64encode(hashlib.sha256(f"arc{i}".encode()).digest()).decode()
            m.prepend("ARC-Authentication-Results", aar)
            m.prepend("ARC-Message-Signature", f"i=1; a=rsa-sha256; c=relaxed/relaxed; d=lists.example.net; s=arc1;\r\n"
                                               f"\th=from:to:subject:date; bh=placeholder; b={fake_sig}")
            m.prepend("ARC-Seal", f"i=1; a=rsa-sha256; cv=none; d=lists.example.net; s=arc1; t=1772438400;\r\n"
                                  f"\tb={fake_sig}")
        _receive(m, rng, t1, "lists.example.net", "lists.example.net", _ip(rng))
        m.prepend("Authentication-Results", _ar("pass", "club-bounces@lists.example.net", dom,
                                                [("fail", dom, b8), ("pass", "lists.example.net", list_b8)], "fail",
                                                "none", "pass" if variant == "forwarded-arc" else None))
        m.prepend("Return-Path", "<club-bounces@lists.example.net>")
    return variant, m


# Spoof


def spoof(rng: random.Random, ring: KeyRing, i: int) -> tuple[str, Mail]:
    variant = ["display-name", "exact-domain", "freemail-impersonation", "forged-hops", "compromised-account"][i % 5]
    m, t = Mail(), _base(rng, i)
    if variant == "compromised-account":
        # A real, authenticated account sending a plain-text lure: headers alone cannot catch this.
        dom = "example.org"
        _headers(m, rng, "Reader Four <reader4@example.org>", "Quick favor", t, dom)
        _text(m, "Are you at your desk? I need you to buy some gift cards for a client today.\n")
        b8 = m.sign(ring, dom, "s1")
        _submit(m, rng, t, f"smtp.{dom}")
        _receive(m, rng, t, f"smtp.{dom}", f"smtp.{dom}", _ip(rng))
        m.prepend("Authentication-Results", _ar("pass", f"reader4@{dom}", dom, [("pass", dom, b8)], "pass"))
        m.prepend("Return-Path", f"<reader4@{dom}>")
        return variant, m
    att = rng.choice([None, None, ("invoice-2231.pdf.exe", "application/octet-stream"),
                      ("statement.docm", "application/vnd.ms-word.document.macroEnabled.12"),
                      ("scan.zip", "application/zip")])
    lure_html = ('<p>Your account needs attention.</p><a href="https://203.0.113.50/login">'
                 'https://billing.example.com/verify</a>')
    if variant == "display-name":
        dom = "example.net"
        _headers(m, rng, f'"billing.example.com Billing" <notice@{dom}>', "Payment failed: action needed", t, dom,
                 reply_to=f"<pay@{rng.choice(['example.org', 'example.net'])}>")
        if att:
            _mixed(m, "Invoice attached.\n", att[0], att[1], f"m{_id(rng, 6)}")
        else:
            _alt(m, "Update your payment details today.\n", lure_html, f"b{_id(rng, 6)}")
        b8 = m.sign(ring, dom, "s1")
        _submit(m, rng, t, f"smtp.{dom}")
        _receive(m, rng, t, f"smtp.{dom}", f"smtp.{dom}", _ip(rng))
        m.prepend("Authentication-Results", _ar("pass", f"notice@{dom}", dom, [("pass", dom, b8)], "pass"))
        m.prepend("Return-Path", f"<notice@{dom}>")
    elif variant in ("exact-domain", "forged-hops"):
        dom = "billing.example.com"
        _headers(m, rng, f"Accounts Team <accounts@{dom}>", "Invoice overdue", t, "mailer.example.net",
                 reply_to="<collections@example.org>" if rng.random() < 0.6 else None,
                 mailer=rng.choice([None, "PHPMailer 5.2.1", "Microsoft Outlook Express 6.00.2900.5512"]))
        if att:
            _mixed(m, "Please see the attached invoice.\n", att[0], att[1], f"m{_id(rng, 6)}")
        elif rng.random() < 0.5:
            _html_b64(m, lure_html)
        else:
            _alt(m, "Pay now.\n", lure_html, f"b{_id(rng, 6)}")
        ip = _ip(rng)
        if variant == "forged-hops":
            # A Received line written by the sender, claiming an origin hop that is out of time order.
            m.prepend("Received", f"from origin.{dom} (origin.{dom} [198.51.100.7])\r\n\tby relay.{dom} with ESMTP "
                                  f"id {_id(rng)}; {_fmt(t + timedelta(hours=3))}")
            m.prepend("Received", f"from relay.{dom} (relay.{dom} [10.20.30.40])\r\n\tby gw.example.net with ESMTP "
                                  f"id {_id(rng)}; {_fmt(t + timedelta(hours=3, seconds=5))}")
        _receive(m, rng, t, f"mail.{dom}", f"host-{ip.replace('.', '-')}.dsl.example.net", ip)
        m.prepend("Authentication-Results", _ar(rng.choice(["pass", "softfail", "fail"]), "bounce@example.net", dom,
                                                [], "fail", rng.choice(["none", "quarantine"])))
        m.prepend("Return-Path", "<bounce@example.net>")
    else:
        dom = "webmail.example.org"
        _headers(m, rng, f"Example Bank Security Team <secure.desk{i}@{dom}>", "Unusual sign-in detected", t, dom,
                 reply_to=f"<verify{i}@example.net>" if rng.random() < 0.7 else None)
        if att:
            _mixed(m, "Review the attached report.\n", att[0], att[1], f"m{_id(rng, 6)}")
        else:
            _alt(m, "Confirm your identity.\n", lure_html, f"b{_id(rng, 6)}")
        b8 = m.sign(ring, dom, "s1")
        _submit(m, rng, t, f"smtp.{dom}")
        _receive(m, rng, t, f"smtp.{dom}", f"smtp.{dom}", _ip(rng))
        m.prepend("Authentication-Results", _ar("pass", f"secure.desk{i}@{dom}", dom, [("pass", dom, b8)], "pass"))
        m.prepend("Return-Path", f"<secure.desk{i}@{dom}>")
    return variant, m


# Lookalike


def lookalike(rng: random.Random, ring: KeyRing, i: int) -> tuple[str, Mail]:
    choices = [
        ("edit-distance", "biling.example.com", "billing.example.com"),
        ("edit-distance", "billling.example.com", "billing.example.com"),
        ("digit-swap", "bi11ing.example.com", "billing.example.com"),
        ("digit-swap", "acc0unts.example.org", "accounts.example.org"),
        ("punycode", _punycode_label("аccounts") + ".example.org", "accounts.example.org"),
        ("embedded", "support.example.net.example.com", "support.example.net"),
        ("digit-swap", "supp0rt.example.net", "support.example.net"),
        # Imitates a domain that is not on the protected list, so the edit-distance check has no target.
        ("unprotected-target", "paymnets.example.com", "payments.example.com"),
    ]
    variant, dom, target = choices[i % len(choices)]
    m, t = Mail(), _base(rng, i)
    display = rng.choice(["Billing", "Account Services", "Support", "Notifications"])
    _headers(m, rng, f"{display} <no-reply@{dom}>", "Please confirm your details", t, dom)
    link_host = dom if rng.random() < 0.6 else f"login.{dom}"
    _alt(m, f"Confirm at https://{link_host}/confirm\n",
         f'<p>Please confirm your details.</p><a href="https://{link_host}/confirm">Confirm now</a>', f"b{_id(rng, 6)}")
    b8 = m.sign(ring, dom, "s1")
    _submit(m, rng, t, f"smtp.{dom}")
    _receive(m, rng, t, f"smtp.{dom}", f"smtp.{dom}", _ip(rng))
    m.prepend("Authentication-Results", _ar("pass", f"bounce@{dom}", dom, [("pass", dom, b8)], "pass"))
    m.prepend("Return-Path", f"<bounce@{dom}>")
    return f"{variant}:{target}", m


# Tampered


def tampered(rng: random.Random, ring: KeyRing, i: int) -> tuple[str, Mail]:
    variant = ["footer-appended", "footer-appended-ar-pass", "subject-changed", "length-tag-append"][i % 4]
    m, t = Mail(), _base(rng, i)
    dom = "billing.example.com"
    _headers(m, rng, f"Billing <statements@{dom}>", "Your March statement", t, dom)
    _text(m, "Your statement is ready in the portal.\n\nThank you.\n")
    b8 = m.sign(ring, dom, "s1", length=len(dkim.canon_body(m.body, "relaxed")) if variant == "length-tag-append"
                else None)
    if variant.startswith("footer") or variant == "length-tag-append":
        m.body += b"\r\nUPDATE: send payment to the new account at https://203.0.113.9/pay\r\n"
    if variant == "subject-changed":
        m.replace("Subject", "URGENT: payment details changed")
    _submit(m, rng, t, f"smtp.{dom}")
    _receive(m, rng, t, f"smtp.{dom}", f"smtp.{dom}", _ip(rng))
    reported = "fail" if variant == "footer-appended" else "pass"
    m.prepend("Authentication-Results", _ar("pass", f"statements@{dom}", dom, [(reported, dom, b8)],
                                            "pass" if reported == "pass" else "fail"))
    m.prepend("Return-Path", f"<statements@{dom}>")
    return variant, m


BUILDERS = {"benign": benign, "spoof": spoof, "lookalike": lookalike, "tampered": tampered}


def build_corpus(per_class: int = 24, seed: int = 7, bits: int = 2048) -> tuple[list[Sample], KeyRing]:
    ring = KeyRing(seed, bits)
    samples = []
    for label in CLASSES:
        rng = random.Random(f"{seed}-{label}")
        for i in range(per_class):
            variant, mail = BUILDERS[label](rng, ring, i)
            safe = variant.split(":")[0]
            samples.append(Sample(f"{label}/{i:03d}-{safe}.eml", label, variant, mail.to_bytes()))
    return samples, ring


def write_corpus(outdir: str, per_class: int = 24, seed: int = 7, bits: int = 2048) -> list[Sample]:
    samples, ring = build_corpus(per_class, seed, bits)
    for s in samples:
        path = os.path.join(outdir, *s.name.split("/"))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as fh:
            fh.write(s.data)
    with open(os.path.join(outdir, "labels.json"), "w", encoding="utf-8", newline="\n") as fh:
        json.dump({"protected": list(PROTECTED), "freemail_extra": list(FREEMAIL_EXTRA),
                   "samples": [{"file": s.name, "label": s.label, "variant": s.variant} for s in samples]},
                  fh, indent=2)
    with open(os.path.join(outdir, "dkim-keys.zone"), "w", encoding="utf-8", newline="\n") as fh:
        fh.write(ring.zone_text())
    return samples
