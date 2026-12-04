"""Organizational-domain heuristic and DMARC-style alignment.

The public suffix data here is a SMALL BUNDLED SUBSET of the Public Suffix List,
enough for common multi-label suffixes. It is not the full list, so the
organizational domain for an unlisted multi-label suffix (for example a
country second-level domain that is missing here) will be computed one label
too short. Real DMARC evaluators use the full list.
"""

from __future__ import annotations

PSL_SUBSET = frozenset({
    # country second-level registries
    "co.uk", "org.uk", "ac.uk", "gov.uk", "ltd.uk", "plc.uk", "me.uk", "net.uk",
    "com.au", "net.au", "org.au", "edu.au", "gov.au",
    "co.nz", "org.nz", "net.nz",
    "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp",
    "co.kr", "or.kr",
    "com.br", "net.br", "org.br",
    "com.cn", "net.cn", "org.cn",
    "com.mx", "com.ar", "com.tr", "com.sg", "com.hk", "com.tw", "com.my",
    "co.in", "net.in", "org.in", "co.za", "co.il", "co.id",
    # private-section suffixes where each subdomain is a separate owner
    "github.io", "gitlab.io", "blogspot.com", "herokuapp.com", "appspot.com",
    "cloudfront.net", "azurewebsites.net", "netlify.app", "vercel.app", "pages.dev",
    "workers.dev", "web.app", "firebaseapp.com", "s3.amazonaws.com",
})

FREEMAIL = frozenset({
    "gmail.com", "googlemail.com", "yahoo.com", "ymail.com", "outlook.com", "hotmail.com",
    "live.com", "msn.com", "aol.com", "icloud.com", "me.com", "mail.com", "gmx.com", "gmx.net",
    "proton.me", "protonmail.com", "yandex.com", "yandex.ru", "zoho.com", "qq.com", "163.com",
    "mail.ru", "tutanota.com",
})


def normalize(domain: str) -> str:
    return (domain or "").strip().strip(".").lower()


def org_domain(domain: str) -> str:
    """Organizational domain: one label below the longest matching public suffix."""
    d = normalize(domain)
    if not d:
        return ""
    labels = d.split(".")
    if len(labels) == 1:
        return d
    suffix_len = 1
    for i in range(len(labels) - 1):
        if ".".join(labels[i:]) in PSL_SUBSET:
            suffix_len = len(labels) - i
            break
    if len(labels) <= suffix_len:
        return d
    return ".".join(labels[-(suffix_len + 1):])


def aligned(a: str, b: str, mode: str = "relaxed") -> bool:
    a, b = normalize(a), normalize(b)
    if not a or not b:
        return False
    if mode == "strict":
        return a == b
    return org_domain(a) == org_domain(b)


def is_under(domain: str, parent: str) -> bool:
    d, p = normalize(domain), normalize(parent)
    return bool(d and p) and (d == p or d.endswith("." + p))


def is_freemail(domain: str, extra: frozenset[str] | set[str] = frozenset()) -> str | None:
    """Return the matching free-mail provider domain, or None."""
    d = normalize(domain)
    for fm in (*FREEMAIL, *extra):
        if is_under(d, fm):
            return normalize(fm)
    return None
