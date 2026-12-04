"""Phishing and spoofing indicators with fixed, published weights.

The score is a HEURISTIC: a sum of hand-picked weights, clamped to 0..100. It is
explainable (every point comes from a listed reason) but it is not a
probability and it was not fitted to real-world mail.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass

from .auth import AuthSummary
from .confusables import check_lookalike, has_punycode, to_unicode
from .content import Content, host_of
from .domains import aligned, is_freemail, is_under, org_domain
from .parse import ParsedMessage, domain_of, parse_address
from .received import Chain

# id: (title, weight, severity, what it means)
RULES: dict[str, tuple[str, int, str, str]] = {
    "spf_fail": ("SPF failed", 20, "high", "The receiving server says the sending IP is not allowed for the envelope domain."),
    "spf_softfail": ("SPF soft-failed", 10, "medium", "The envelope domain marks the sending IP as probably not allowed."),
    "spf_missing": ("No SPF result", 3, "low", "No SPF result was recorded, so the envelope sender is unchecked."),
    "dkim_fail": ("DKIM failed (reported)", 15, "medium", "The receiving server reported a DKIM failure."),
    "dkim_missing": ("No DKIM signature", 5, "low", "Nothing in the message is signed."),
    "dkim_body_hash_fail": ("DKIM body hash mismatch", 25, "high", "The body no longer matches the bh= hash: it changed after signing."),
    "dkim_signature_fail": ("DKIM signature invalid", 30, "high", "The signature does not verify with the supplied key: a signed header changed."),
    "dkim_length_tag": ("DKIM l= tag in use", 10, "medium", "Only part of the body is signed; content can be appended without breaking DKIM."),
    "dkim_unsigned_append": ("Unsigned text after the l= limit", 25, "high", "The signature covers only part of the body and extra content follows it."),
    "dmarc_fail": ("DMARC failed (reported)", 25, "high", "The receiving server reported a DMARC failure for the From domain."),
    "dmarc_unaligned": ("No aligned authentication", 20, "high", "Neither SPF nor DKIM passed for a domain aligned with From (computed here, relaxed mode)."),
    "auth_missing": ("No authentication headers", 5, "low", "No Authentication-Results or Received-SPF header, so results cannot be read."),
    "arc_broken": ("ARC chain broken", 10, "medium", "The ARC sets are missing pieces, out of order, or record a failure."),
    "arc_rescue": ("ARC vouches for a forwarded message", -15, "info", "Final DMARC failed, but an intact ARC chain says the first hop saw DMARC pass. Trust depends on trusting the sealer."),
    "dmarc_aligned_pass": ("Aligned authentication passed", -15, "info", "SPF or DKIM passed for a domain aligned with From."),
    "multiple_from": ("More than one From header", 25, "high", "Mail clients may show a different sender than the one authenticated."),
    "display_name_spoof": ("Display name hides another address", 30, "high", "The display name contains an address or domain that differs from the real sender."),
    "display_name_brand": ("Display name uses a protected brand", 20, "high", "The display name mentions a protected domain the sender does not belong to."),
    "lookalike_domain": ("Lookalike domain", 35, "high", "A sender domain resembles a protected domain (confusables, edit distance, or embedding)."),
    "punycode_domain": ("Punycode sender domain", 10, "medium", "The sender domain uses an internationalized (xn--) label."),
    "reply_to_divergence": ("Reply-To goes elsewhere", 15, "medium", "Replies go to a different organization than the From address."),
    "return_path_mismatch": ("Return-Path differs from From", 5, "low", "Envelope sender and From are different organizations (common for mailing services)."),
    "freemail_impersonation": ("Free-mail sender posing as an organization", 15, "medium", "A free-mail address with an organization-style display name."),
    "freemail_in_chain": ("Free-mail provider in the relay chain", 10, "medium", "A free-mail provider relayed a message whose From is a different domain."),
    "message_id_missing": ("Message-ID missing", 10, "medium", "Almost every legitimate mail system adds a Message-ID."),
    "message_id_mismatch": ("Message-ID domain differs", 5, "low", "The Message-ID domain matches neither the From domain nor any DKIM signer."),
    "xmailer_anomaly": ("Unusual X-Mailer", 10, "medium", "The X-Mailer names a bulk-mailing kit or an obsolete client."),
    "date_missing": ("Date header missing", 5, "low", "The message has no Date header."),
    "base64_html_only": ("Base64 HTML-only body", 10, "medium", "The only readable body is base64-encoded HTML, a common filter-evasion pattern."),
    "attachment_double_ext": ("Attachment with a double extension", 30, "high", "A file name like invoice.pdf.exe hides the real type."),
    "attachment_executable": ("Executable or script attachment", 25, "high", "The attachment can run code when opened."),
    "attachment_macro": ("Macro-capable document", 15, "medium", "Office formats that can carry macros."),
    "attachment_archive": ("Archive attachment", 5, "low", "Archives can hide the real file from scanners."),
    "link_text_mismatch": ("Link text shows a different site", 20, "high", "The visible link text names one site but the link goes to another."),
    "link_ip_literal": ("Link to a raw IP address", 15, "medium", "Legitimate mail rarely links to a bare IP."),
    "link_lookalike": ("Link to a lookalike domain", 25, "high", "A link host resembles a protected domain."),
    "link_punycode": ("Link to a punycode host", 10, "medium", "A link host uses an internationalized (xn--) label."),
    "hop_impossible_order": ("Impossible hop order", 15, "medium", "A later hop is stamped well before an earlier one, a sign of forged Received headers."),
    "hop_clock_skew": ("Clock skew in the chain", 5, "low", "Timestamps disagree by a small amount or the Date header is off."),
    "hop_private_odd": ("Private or reserved IP in an odd position", 10, "medium", "A private or reserved address appears where only internet hops should be."),
    "hop_helo_mismatch": ("HELO does not match reverse DNS", 5, "low", "The name the client announced differs from the name the server recorded."),
}

SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}

VERDICTS = [
    (50, "likely-spoofed", "Likely spoofed or malicious"),
    (20, "suspicious", "Suspicious, check before acting"),
    (0, "low-risk", "No strong signs of spoofing"),
]

EXECUTABLE = {"exe", "scr", "js", "jse", "vbs", "vbe", "bat", "cmd", "com", "pif", "hta", "lnk", "msi", "jar",
              "ps1", "wsf", "wsh", "cpl", "reg", "dll", "iso", "img", "vhd", "vhdx", "one", "html", "htm", "svg"}
MACRO = {"docm", "dotm", "xlsm", "xltm", "xlam", "pptm", "potm", "ppam", "sldm", "doc", "xls", "ppt", "rtf"}
ARCHIVE = {"zip", "rar", "7z", "gz", "tgz", "tar", "bz2", "xz", "cab", "ace", "arj", "lzh", "z"}
DOC_LIKE = {"pdf", "doc", "docx", "xls", "xlsx", "txt", "jpg", "jpeg", "png", "gif", "csv", "rtf", "ppt", "pptx"}

XMAILER_BAD = [
    (re.compile(r"phpmailer", re.I), "PHPMailer is a common bulk/phishing kit sender"),
    (re.compile(r"outlook express", re.I), "Outlook Express has not shipped since 2006"),
    (re.compile(r"microsoft (office )?outlook (11|12)\b|outlook,? build 1[01]\.", re.I), "very old Outlook build"),
    (re.compile(r"microsoft cdo", re.I), "CDO scripting interface, not a mail client"),
    (re.compile(r"sendblaster|atomic mail|gammadyne|mass mail|bulk mail|turbo-mailer|superMailer", re.I),
     "bulk-mailing tool"),
    (re.compile(r"^[0-9a-f]{12,}$", re.I), "random hex string"),
]

ORG_WORDS = re.compile(
    r"\b(support|billing|security|account|accounts|team|bank|admin|administrator|service|services|helpdesk|"
    r"help desk|it department|payroll|invoice|finance|hr|human resources|it support|verification|alert|official)\b",
    re.I)


@dataclass
class Indicator:
    id: str
    detail: str
    evidence: str = ""
    line: int | None = None

    @property
    def title(self) -> str:
        return RULES[self.id][0]

    @property
    def weight(self) -> int:
        return RULES[self.id][1]

    @property
    def severity(self) -> str:
        return RULES[self.id][2]

    def to_dict(self) -> dict:
        return {"id": self.id, "title": self.title, "weight": self.weight, "severity": self.severity,
                "detail": self.detail, "evidence": self.evidence, "line": self.line}


@dataclass
class Settings:
    protected: tuple[str, ...] = ()
    freemail_extra: frozenset[str] = frozenset()


def _ext_list(filename: str) -> list[str]:
    name = filename.strip().strip(".").lower()
    return [p.strip() for p in name.split(".")[1:]]


def _add(out: list[Indicator], seen: set[str], ind: Indicator) -> None:
    """Each indicator id is counted once; extra evidence is appended to the first one."""
    if ind.id in seen:
        for existing in out:
            if existing.id == ind.id and ind.detail not in existing.detail:
                existing.detail += " | " + ind.detail
        return
    seen.add(ind.id)
    out.append(ind)


def find_indicators(msg: ParsedMessage, auth: AuthSummary, chain: Chain, content: Content,
                    settings: Settings) -> list[Indicator]:
    out: list[Indicator] = []
    seen: set[str] = set()

    def add(id_: str, detail: str, evidence: str = "", line: int | None = None) -> None:
        _add(out, seen, Indicator(id_, detail, evidence, line))

    from_h = msg.get("From")
    from_line = from_h.line if from_h else None
    fa = auth.from_addr
    fd = auth.from_domain
    ar_line = auth.primary_ar.line if auth.primary_ar else None

    # Authentication
    if auth.spf_result in ("fail", "permerror"):
        add("spf_fail", f"SPF {auth.spf_result} for {auth.spf_domain or 'unknown domain'} ({auth.spf_source}).",
            line=ar_line)
    elif auth.spf_result == "softfail":
        add("spf_softfail", f"SPF softfail for {auth.spf_domain or 'unknown domain'}.", line=ar_line)
    elif auth.spf_result in ("none", "") and auth.has_auth_data:
        add("spf_missing", "No SPF result in the authentication headers.", line=ar_line)
    if not auth.has_auth_data:
        add("auth_missing", "Neither Authentication-Results nor Received-SPF is present.")
    sigs = msg.get_all("DKIM-Signature")
    if not sigs and not auth.dkim:
        add("dkim_missing", "No DKIM-Signature header.")
    arc_ok_dmarc = False
    arc_dkim_pass: set[str] = set()
    if auth.arc.status == "pass" and auth.arc.sets:
        first = auth.arc.sets[0].aar
        arc_ok_dmarc = bool(first and any(r.result == "pass" for r in first.find("dmarc")))
        if arc_ok_dmarc and first:
            arc_dkim_pass = {r.props.get("header.d", "").lower() for r in first.find("dkim") if r.result == "pass"}
    for v in auth.dkim:
        # A forwarder that changed the body is expected to break the author's DKIM; an intact ARC
        # chain that saw it pass explains the break, so it is not counted again.
        explained = v.d in arc_dkim_pass
        if v.reported in ("fail", "permerror", "neutral") and not explained:
            add("dkim_fail", f"Reported dkim={v.reported} for d={v.d}.", line=ar_line)
        r = v.offline
        if r is None:
            continue
        if r.body_hash == "fail" and not explained:
            add("dkim_body_hash_fail", f"d={r.d}: {r.body_hash_detail}", line=r.line)
        if r.signature == "fail" and not explained:
            add("dkim_signature_fail", f"d={r.d} s={r.s}: {r.signature_detail}", line=r.line)
        if r.l is not None:
            if r.unsigned_body_bytes > 0 and r.body_hash == "pass":
                add("dkim_unsigned_append", f"d={r.d} signs {r.l} body bytes and {r.unsigned_body_bytes} more bytes "
                                            "follow that no signature covers.", line=r.line)
            else:
                add("dkim_length_tag", f"d={r.d} signs only the first {r.l} body bytes.", line=r.line)
    if auth.arc.status == "fail":
        add("arc_broken", "; ".join(auth.arc.problems))
    if auth.dmarc_reported == "fail":
        if arc_ok_dmarc:
            add("arc_rescue", f"DMARC failed at the final hop, but ARC i=1 (sealed by "
                              f"{(auth.arc.sets[0].seal or {}).get('d', '?')}) recorded dmarc=pass.")
        add("dmarc_fail", f"Reported dmarc=fail for {fd or 'the From domain'}"
                          + (f" (policy p={auth.dmarc_policy})" if auth.dmarc_policy else "") + ".", line=ar_line)
    elif auth.dmarc_reported != "pass" and auth.dmarc_relaxed == "fail":
        if arc_ok_dmarc:
            add("arc_rescue", "No aligned pass at the final hop, but ARC i=1 recorded dmarc=pass.")
        add("dmarc_unaligned", f"SPF domain {auth.spf_domain or '-'} ({auth.spf_result}) and DKIM domains "
                               f"{', '.join(v.d for v in auth.dkim) or '-'} do not give an aligned pass for {fd}.")
    aligned_pass = auth.dmarc_reported == "pass" or (auth.dmarc_reported == "none" and auth.dmarc_relaxed == "pass")
    if aligned_pass and not any(i.id in ("dkim_body_hash_fail", "dkim_signature_fail") for i in out):
        add("dmarc_aligned_pass", "Aligned SPF or DKIM pass for " + (fd or "the From domain") + ".")

    # Sender identity
    if auth.from_count > 1:
        add("multiple_from", f"{auth.from_count} From headers.", line=from_line)
    if fa:
        disp = fa.display
        for m in re.finditer(r"[\w.+-]+@([\w-]+(?:\.[\w-]+)+)|\b((?:[a-z0-9-]+\.)+[a-z]{2,})\b", disp, re.I):
            dom = (m.group(1) or m.group(2) or "").lower()
            if dom and not aligned(dom, fd):
                add("display_name_spoof", f"Display name '{disp}' shows {dom}, but the address is {fa.addr}.",
                    evidence=disp, line=from_line)
                break
        for p in settings.protected:
            label = org_domain(p).split(".")[0]
            if fd and not is_under(fd, p) and (p.lower() in disp.lower()
                                               or (len(label) > 3 and label not in ("example",)
                                                   and re.search(rf"\b{re.escape(label)}\b", disp, re.I))):
                add("display_name_brand", f"Display name mentions {p} but the sender is {fd}.", evidence=disp,
                    line=from_line)
                break
        fm = is_freemail(fd, settings.freemail_extra)
        if fm and ORG_WORDS.search(disp):
            add("freemail_impersonation", f"'{disp}' sends from free-mail provider {fm}.", evidence=disp,
                line=from_line)

    checks: list[tuple[str, str, int | None]] = []
    if fd:
        checks.append(("From", fd, from_line))
    rt_h = msg.get("Reply-To")
    if rt_h:
        rt = parse_address(rt_h.unfolded)
        if rt and rt.domain:
            checks.append(("Reply-To", rt.domain, rt_h.line))
            if fd and not aligned(rt.domain, fd):
                add("reply_to_divergence", f"Reply-To is {rt.addr} ({org_domain(rt.domain)}) while From is "
                                           f"{org_domain(fd)}.", line=rt_h.line)
    if auth.return_path:
        rp_h = msg.get("Return-Path")
        checks.append(("Return-Path", auth.return_path, rp_h.line if rp_h else None))
        if fd and not aligned(auth.return_path, fd):
            add("return_path_mismatch", f"Return-Path domain {auth.return_path} vs From domain {fd}.",
                line=rp_h.line if rp_h else None)
    for hdr, dom, line in checks:
        for hit in check_lookalike(dom, list(settings.protected)):
            add("lookalike_domain", f"{hdr} domain {to_unicode(dom)} looks like {hit.protected}: "
                                    + ", ".join(hit.reasons) + ".", evidence=dom, line=line)
        if has_punycode(dom):
            add("punycode_domain", f"{hdr} domain {dom} decodes to {to_unicode(dom)}.", evidence=dom, line=line)

    for hop in chain.hops:
        for host in (hop.helo, hop.rdns, hop.by):
            fm = is_freemail(host or "", settings.freemail_extra) if host and "." in host else None
            if fm and fd and not is_under(fd, fm):
                add("freemail_in_chain", f"Hop {hop.index} involves {host} (free-mail provider {fm}) but From is "
                                         f"{fd}.", line=hop.line)
                break

    mid_h = msg.get("Message-ID")
    if not mid_h or not mid_h.unfolded.strip():
        add("message_id_missing", "No Message-ID header.")
    else:
        mid_dom = domain_of(mid_h.unfolded.strip().strip("<>"))
        dkim_ds = [v.d for v in auth.dkim]
        if mid_dom and fd and not aligned(mid_dom, fd) and not any(aligned(mid_dom, d) for d in dkim_ds) \
                and not aligned(mid_dom, auth.return_path or ""):
            add("message_id_mismatch", f"Message-ID domain {mid_dom} vs From domain {fd}.", line=mid_h.line)
    xm_h = msg.get("X-Mailer")
    if xm_h:
        xm = xm_h.decoded.strip()
        for pat, why in XMAILER_BAD:
            if pat.search(xm):
                add("xmailer_anomaly", f"X-Mailer '{xm}': {why}.", evidence=xm, line=xm_h.line)
                break
    if not msg.get("Date"):
        add("date_missing", "No Date header.")

    # Body
    readable = [p for p in content.parts if p not in content.attachments and p.content_type.startswith("text/")]
    if readable and all(p.content_type == "text/html" for p in readable) and \
            any(p.cte == "base64" for p in readable):
        add("base64_html_only", "The body has no text/plain part and the HTML is base64-encoded.")
    for att in content.attachments:
        name = att.filename or "(unnamed)"
        exts = _ext_list(att.filename)
        if "‮" in att.filename:
            add("attachment_double_ext", f"'{name}' contains a right-to-left override character.", evidence=name)
        if len(exts) >= 2 and exts[-2] in DOC_LIKE and exts[-1] in EXECUTABLE | MACRO | ARCHIVE:
            add("attachment_double_ext", f"'{name}' looks like .{exts[-2]} but is .{exts[-1]}.", evidence=name)
        last = exts[-1] if exts else ""
        if last in EXECUTABLE:
            add("attachment_executable", f"'{name}' (.{last}).", evidence=name)
        elif last in MACRO:
            add("attachment_macro", f"'{name}' (.{last}).", evidence=name)
        elif last in ARCHIVE:
            add("attachment_archive", f"'{name}' (.{last}).", evidence=name)
    for link in content.links:
        host = link.host
        if not host:
            continue
        shown = link.text.strip()
        if shown and re.fullmatch(r"(?:https?://)?(?:[\w-]+\.)+[a-z]{2,}(?:[/?#]\S*)?", shown, re.I):
            shown_host = host_of(shown)
            if shown_host and not aligned(shown_host, host):
                add("link_text_mismatch", f"Text '{shown}' links to {host}.", evidence=link.href)
        try:
            ipaddress.ip_address(host.strip("[]"))
            add("link_ip_literal", f"Link to {host}.", evidence=link.href)
        except ValueError:
            pass
        for hit in check_lookalike(host, list(settings.protected)):
            add("link_lookalike", f"Link host {to_unicode(host)} looks like {hit.protected}: "
                                  + ", ".join(hit.reasons) + ".", evidence=link.href)
        if has_punycode(host):
            add("link_punycode", f"Link host {host} decodes to {to_unicode(host)}.", evidence=link.href)

    for f in chain.findings:
        add(f["id"], f["detail"], line=f.get("line"))

    out.sort(key=lambda i: (SEVERITY_ORDER[i.severity], -abs(i.weight), i.id))
    return out


def score(indicators: list[Indicator]) -> tuple[int, str, str]:
    total = max(0, min(100, sum(i.weight for i in indicators)))
    for threshold, key, label in VERDICTS:
        if total >= threshold:
            return total, key, label
    return total, VERDICTS[-1][1], VERDICTS[-1][2]
