"""SPF, DKIM and DMARC alignment, worked out from the headers.

SPF and DMARC results are read from Authentication-Results or Received-SPF.
Alignment is recomputed here from the domains, in both relaxed and strict
mode, because the published DMARC policy (and so the real mode) needs DNS.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .authres import ArcChain, AuthResults, all_auth_results, all_received_spf, parse_arc, parse_tag_list
from .dkim import DkimResult
from .domains import aligned, org_domain
from .parse import Address, ParsedMessage, domain_of, parse_address


@dataclass
class DkimView:
    d: str
    reported: str  # result from Authentication-Results, or "unreported"
    offline: DkimResult | None
    aligned_relaxed: bool
    aligned_strict: bool

    @property
    def passes(self) -> bool:
        if self.offline and self.offline.body_hash == "fail":
            return False
        if self.offline and self.offline.signature == "pass":
            return True
        if self.offline and self.offline.signature == "fail":
            return False
        return self.reported == "pass"

    def to_dict(self) -> dict:
        return {"d": self.d, "reported": self.reported, "passes": self.passes,
                "aligned_relaxed": self.aligned_relaxed, "aligned_strict": self.aligned_strict,
                "offline": self.offline.to_dict() if self.offline else None}


@dataclass
class AuthSummary:
    from_addr: Address | None
    from_domain: str
    from_count: int
    spf_result: str
    spf_domain: str
    spf_source: str
    spf_aligned_relaxed: bool
    spf_aligned_strict: bool
    dkim: list[DkimView]
    dmarc_reported: str
    dmarc_policy: str
    dmarc_relaxed: str
    dmarc_strict: str
    arc: ArcChain
    primary_ar: AuthResults | None
    other_ar: list[AuthResults]
    return_path: str
    notes: list[str] = field(default_factory=list)

    @property
    def has_auth_data(self) -> bool:
        return self.primary_ar is not None or self.spf_source == "Received-SPF"

    def to_dict(self) -> dict:
        return {
            "from": {"display": self.from_addr.display if self.from_addr else "",
                     "address": self.from_addr.addr if self.from_addr else "",
                     "domain": self.from_domain, "org_domain": org_domain(self.from_domain),
                     "count": self.from_count},
            "return_path": self.return_path,
            "spf": {"result": self.spf_result, "domain": self.spf_domain, "source": self.spf_source,
                    "org_domain": org_domain(self.spf_domain),
                    "aligned_relaxed": self.spf_aligned_relaxed, "aligned_strict": self.spf_aligned_strict},
            "dkim": [d.to_dict() for d in self.dkim],
            "dmarc": {"reported": self.dmarc_reported, "policy": self.dmarc_policy,
                      "computed_relaxed": self.dmarc_relaxed, "computed_strict": self.dmarc_strict},
            "arc": self.arc.to_dict(),
            "authentication_results": [a.to_dict() for a in ([self.primary_ar] if self.primary_ar else [])
                                       + self.other_ar],
            "notes": self.notes,
        }


def summarize(msg: ParsedMessage, dkim_results: list[DkimResult]) -> AuthSummary:
    notes: list[str] = []
    froms = msg.get_all("From")
    from_addr = parse_address(froms[0].unfolded) if froms else None
    from_domain = from_addr.domain if from_addr else ""
    if len(froms) > 1:
        notes.append(f"{len(froms)} From headers: RFC 5322 allows one; DMARC receivers usually reject this.")
    rp_h = msg.get("Return-Path")
    return_path = domain_of(rp_h.unfolded) if rp_h else ""

    ars = all_auth_results(msg)
    primary = ars[0] if ars else None
    others = ars[1:]
    if len({a.authserv_id for a in ars}) > 1:
        notes.append("Authentication-Results from more than one authserv-id; only the topmost (added last, by "
                     "the receiving server) is used. Lower ones can be forged by the sender.")

    spf_result, spf_domain, spf_source = "none", "", "none"
    if primary and primary.find("spf"):
        r = primary.find("spf")[0]
        spf_result = r.result
        spf_domain = domain_of(r.props.get("smtp.mailfrom", "")) or r.props.get("smtp.mailfrom", "").lower()
        if not spf_domain and r.props.get("smtp.helo"):
            spf_domain = r.props["smtp.helo"].lower()
        spf_source = "Authentication-Results"
    else:
        rspf = all_received_spf(msg)
        if rspf:
            spf_result = rspf[0].result
            spf_domain = domain_of(rspf[0].props.get("envelope-from", "")) or rspf[0].props.get("helo", "").lower()
            spf_source = "Received-SPF"
    if not spf_domain:
        spf_domain = return_path

    reported_dkim = {}
    if primary:
        for r in primary.find("dkim"):
            d = (r.props.get("header.d") or domain_of(r.props.get("header.i", "")) or "").lower()
            if d and (d not in reported_dkim or r.result == "pass"):
                reported_dkim[d] = r.result
    views: list[DkimView] = []
    seen = set()
    for res in dkim_results:
        views.append(DkimView(res.d, reported_dkim.get(res.d, "unreported"), res,
                              aligned(res.d, from_domain), aligned(res.d, from_domain, "strict")))
        seen.add(res.d)
    for d, result in reported_dkim.items():
        if d not in seen:
            views.append(DkimView(d, result, None, aligned(d, from_domain), aligned(d, from_domain, "strict")))
    if not dkim_results:
        for h in msg.get_all("DKIM-Signature"):
            d = parse_tag_list(h.unfolded).get("d", "").lower()
            if d and d not in seen and d not in reported_dkim:
                views.append(DkimView(d, "unreported", None, aligned(d, from_domain),
                                      aligned(d, from_domain, "strict")))

    dmarc_reported, policy = "none", ""
    if primary and primary.find("dmarc"):
        r = primary.find("dmarc")[0]
        dmarc_reported = r.result
        policy = r.props.get("policy.p", "")

    spf_pass = spf_result == "pass"
    spf_rel, spf_str = aligned(spf_domain, from_domain), aligned(spf_domain, from_domain, "strict")

    def computed(mode: str) -> str:
        if not from_domain:
            return "unknown"
        if not primary and spf_source == "none" and not any(v.offline and v.offline.signature in ("pass", "fail")
                                                            for v in views):
            return "unknown"
        spf_ok = spf_pass and (spf_rel if mode == "relaxed" else spf_str)
        dkim_ok = any(v.passes and (v.aligned_relaxed if mode == "relaxed" else v.aligned_strict) for v in views)
        return "pass" if spf_ok or dkim_ok else "fail"

    return AuthSummary(from_addr, from_domain, len(froms), spf_result, spf_domain, spf_source, spf_rel, spf_str,
                       views, dmarc_reported, policy, computed("relaxed"), computed("strict"), parse_arc(msg),
                       primary, others, return_path, notes)
