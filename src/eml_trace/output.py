"""Text, JSON and SARIF renderers."""

from __future__ import annotations

import json

from . import __version__
from .analyze import HEURISTIC_NOTE, Report
from .auth import AuthSummary
from .dkim import DkimResult
from .indicators import RULES
from .received import Chain


def to_json(report: Report) -> str:
    return json.dumps(report.to_dict(), indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def _fmt_delay(s: float | None) -> str:
    if s is None:
        return "-"
    sign = "-" if s < 0 else "+"
    s = abs(s)
    if s < 120:
        return f"{sign}{s:.0f}s"
    if s < 7200:
        return f"{sign}{s / 60:.1f}m"
    return f"{sign}{s / 3600:.1f}h"


def text_hops(chain: Chain) -> str:
    lines = ["Received chain (oldest first; only the top hop, added by your own server, is fully trustworthy)"]
    if not chain.hops:
        return lines[0] + "\n  (no Received headers)\n"
    for h in chain.hops:
        src = h.helo or "?"
        if h.rdns:
            src += f" (rDNS {h.rdns})"
        if h.ip:
            src += f" [{h.ip}, {h.ip_class}]"
        when = h.date.isoformat() if h.date else (h.date_raw or "no date")
        lines.append(f"  {h.index:>2}. {src} -> {h.by or '?'}")
        lines.append(f"      with {h.with_ or '?'}  at {when}  delay {_fmt_delay(h.delay_s)}"
                     + (f"  flags: {', '.join(h.flags)}" if h.flags else ""))
    for f in chain.findings:
        lines.append(f"  ! {f['detail']}")
    return "\n".join(lines) + "\n"


def text_auth(auth: AuthSummary) -> str:
    d = auth.to_dict()
    yn = {True: "aligned", False: "not aligned"}
    lines = [
        "Authentication",
        f"  From domain:   {auth.from_domain or '-'} (organizational: {d['from']['org_domain'] or '-'})",
        f"  SPF:           {auth.spf_result} for {auth.spf_domain or '-'} via {auth.spf_source}; "
        f"relaxed {yn[auth.spf_aligned_relaxed]}, strict {yn[auth.spf_aligned_strict]}",
    ]
    if not auth.dkim:
        lines.append("  DKIM:          no signatures")
    for v in auth.dkim:
        off = ""
        if v.offline:
            off = f"; offline body hash {v.offline.body_hash}, signature {v.offline.signature}"
        lines.append(f"  DKIM d={v.d}: reported {v.reported}{off}; relaxed {yn[v.aligned_relaxed]}, "
                     f"strict {yn[v.aligned_strict]}")
    lines.append(f"  DMARC:         reported {auth.dmarc_reported}"
                 + (f" (p={auth.dmarc_policy})" if auth.dmarc_policy else "")
                 + f"; computed here: relaxed {auth.dmarc_relaxed}, strict {auth.dmarc_strict}")
    lines.append(f"  ARC:           {auth.arc.status}"
                 + (f" ({len(auth.arc.sets)} sets, structural check only)" if auth.arc.sets else ""))
    for p in auth.arc.problems:
        lines.append(f"    ! {p}")
    for n in auth.notes:
        lines.append(f"  note: {n}")
    lines.append("  SPF is read from headers only: without DNS it cannot be re-evaluated.")
    return "\n".join(lines) + "\n"


def text_dkim(results: list[DkimResult]) -> str:
    if not results:
        return "DKIM: no DKIM-Signature headers.\n"
    lines = []
    for r in results:
        lines.append(f"DKIM signature #{r.index} (line {r.line}): d={r.d} s={r.s} a={r.a} c={r.c}")
        lines.append(f"  signed headers: {', '.join(r.h) or '-'}")
        lines.append(f"  body hash:      {r.body_hash.upper()}  {r.body_hash_detail}")
        lines.append(f"  signature:      {r.signature.upper()}  {r.signature_detail}")
        if r.key_bits:
            lines.append(f"  key:            {r.key_bits} bits from {r.key_source}")
        lines.append(f"  cross-check:    {r.crosscheck}")
        for n in r.notes:
            lines.append(f"  note: {n}")
    if any(r.l is not None for r in results):
        lines.append("About l=: a signature with a body length limit stays valid when anyone appends text after "
                     "that many bytes, so a forwarder or attacker can add a new message below the signed part.")
    return "\n".join(lines) + "\n"


def to_text(report: Report) -> str:
    d = report.to_dict()
    s = d["summary"]
    lines = [
        f"eml-trace {__version__}: {report.msg.source_name}",
        f"Subject: {s['subject']}",
        f"From:    {s['from']}",
        "",
        f"VERDICT: {report.verdict_label} (score {report.score}/100)",
        HEURISTIC_NOTE,
        "",
        "Reasons (weight, severity):",
    ]
    if not report.indicators:
        lines.append("  none")
    for i in report.indicators:
        lines.append(f"  {i.weight:+4d}  {i.severity:<6} {i.title}: {i.detail}")
    lines.append("")
    lines.append(text_auth(report.auth))
    lines.append(text_hops(report.chain))
    lines.append(text_dkim(report.dkim))
    if report.content.links:
        lines.append(f"Links found (not fetched): {len(report.content.links)}")
        for link in report.content.links[:20]:
            lines.append(f"  {link.host or '?'}  {link.href[:100]}" + (f"  text='{link.text[:60]}'" if link.text else ""))
    if report.content.attachments:
        lines.append("Attachments:")
        for a in report.content.attachments:
            lines.append(f"  {a.filename or '(unnamed)'}  {a.content_type}")
    for n in report.msg.notes:
        lines.append(f"parse note: {n}")
    return "\n".join(lines).rstrip() + "\n"


_LEVEL = {"high": "error", "medium": "warning", "low": "note", "info": "note"}


def to_sarif(reports: list[Report]) -> str:
    rules = [{
        "id": rid, "name": "".join(w.capitalize() for w in rid.split("_")),
        "shortDescription": {"text": title}, "fullDescription": {"text": meaning},
        "defaultConfiguration": {"level": _LEVEL[sev]},
        "properties": {"weight": weight, "severity": sev},
    } for rid, (title, weight, sev, meaning) in sorted(RULES.items())]
    index = {r["id"]: n for n, r in enumerate(rules)}
    results = []
    for rep in reports:
        for i in rep.indicators:
            if i.weight <= 0:
                continue
            loc = {"physicalLocation": {"artifactLocation": {"uri": rep.msg.source_name}}}
            if i.line:
                loc["physicalLocation"]["region"] = {"startLine": i.line}
            results.append({
                "ruleId": i.id, "ruleIndex": index[i.id], "level": _LEVEL[i.severity],
                "message": {"text": f"{i.title}: {i.detail}"}, "locations": [loc],
                "properties": {"weight": i.weight, "verdict": rep.verdict, "score": rep.score},
            })
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "eml-trace", "version": __version__,
                                "informationUri": "https://github.com/chasebuilds/eml-trace", "rules": rules}},
            "results": results,
        }],
    }
    return json.dumps(sarif, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
