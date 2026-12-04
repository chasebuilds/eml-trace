"""Run every check on one message and collect a deterministic report."""

from __future__ import annotations

from dataclasses import dataclass

from . import __version__
from .auth import AuthSummary, summarize
from .content import Content, inspect
from .dkim import DkimResult, KeyStore, verify_message
from .indicators import RULES, Indicator, Settings, find_indicators, score
from .parse import ParsedMessage
from .received import Chain, analyze_chain

HEURISTIC_NOTE = ("The score is a heuristic: a sum of fixed, published weights clamped to 0-100. It is not a "
                  "probability. Read the reasons, not just the number.")


@dataclass
class Report:
    msg: ParsedMessage
    chain: Chain
    dkim: list[DkimResult]
    auth: AuthSummary
    content: Content
    indicators: list[Indicator]
    score: int
    verdict: str
    verdict_label: str
    settings: Settings

    def to_dict(self) -> dict:
        m = self.msg
        return {
            "tool": {"name": "eml-trace", "version": __version__},
            "source": m.source_name,
            "summary": {
                "subject": m.value("Subject"), "from": m.value("From"), "to": m.value("To"),
                "date": m.value("Date"), "message_id": m.value("Message-ID"),
            },
            "verdict": {"key": self.verdict, "label": self.verdict_label, "score": self.score,
                        "note": HEURISTIC_NOTE},
            "indicators": [i.to_dict() for i in self.indicators],
            "auth": self.auth.to_dict(),
            "hops": self.chain.to_dict(),
            "content": self.content.to_dict(),
            "headers": [{"name": h.name, "line": h.line, "raw": h.raw.replace("\r\n", "\n")} for h in m.headers],
            "parse_notes": m.notes,
            "settings": {"protected": list(self.settings.protected),
                         "freemail_extra": sorted(self.settings.freemail_extra)},
            "weights": {k: {"title": v[0], "weight": v[1], "severity": v[2], "meaning": v[3]}
                        for k, v in sorted(RULES.items())},
        }


def analyze(msg: ParsedMessage, keys: KeyStore | None = None, settings: Settings | None = None) -> Report:
    settings = settings or Settings()
    chain = analyze_chain(msg)
    dkim = verify_message(msg, keys)
    auth = summarize(msg, dkim)
    content = inspect(msg)
    indicators = find_indicators(msg, auth, chain, content, settings)
    total, key, label = score(indicators)
    return Report(msg, chain, dkim, auth, content, indicators, total, key, label, settings)
