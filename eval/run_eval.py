"""Evaluate eml-trace on the synthetic labeled corpus and write eval/results.md.

Run from the repo root:  python eval/run_eval.py [--per-class 24] [--seed 7]

The corpus is generated in memory (nothing is written except results.md).
Caveat that the results file repeats: one author wrote both the generator and
the analyzer, so these numbers show the analyzer does what it was designed to
do on mail shaped the way its author imagined. They say little about real mail.
"""

from __future__ import annotations

import argparse
import os
import sys
from collections import Counter, defaultdict

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))

from eml_trace.analyze import analyze
from eml_trace.dkim import KeyStore, parse_zone_file
from eml_trace.generate import CLASSES, FREEMAIL_EXTRA, PROTECTED, build_corpus
from eml_trace.indicators import RULES, Settings
from eml_trace.parse import load_bytes


def run(per_class: int, seed: int, bits: int) -> dict:
    samples, ring = build_corpus(per_class, seed, bits)
    keys = KeyStore(parse_zone_file(ring.zone_text()))
    settings = Settings(PROTECTED, frozenset(FREEMAIL_EXTRA))
    rows = []
    for s in samples:
        rep = analyze(load_bytes(s.data, s.name), keys, settings)
        rows.append((s, rep))
    return {"rows": rows}


def pct(a: int, b: int) -> str:
    return f"{100 * a / b:.0f}%" if b else "n/a"


def render(rows, per_class: int, seed: int, bits: int) -> str:
    flagged = lambda rep: rep.verdict != "low-risk"  # noqa: E731
    tp = sum(1 for s, r in rows if s.label != "benign" and flagged(r))
    fp = sum(1 for s, r in rows if s.label == "benign" and flagged(r))
    fn = sum(1 for s, r in rows if s.label != "benign" and not flagged(r))
    tn = sum(1 for s, r in rows if s.label == "benign" and not flagged(r))
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    out = [
        "# eml-trace evaluation (synthetic corpus)",
        "",
        "**Read this first.** Every message here is synthetic, made by `eml_trace.generate`. The same author wrote",
        "the generator and the analyzer, so the corpus contains exactly the patterns the analyzer was built to",
        "find. Treat these numbers as a regression check and a demo of the reasoning, not as an estimate of how it",
        "does on real mail. Verdict thresholds and weights were set by hand and then checked on this corpus, which",
        "inflates the scores further.",
        "",
        f"Corpus: {len(rows)} messages, {per_class} per class, seed {seed}, {bits}-bit runtime TEST key.",
        f"Protected domains: {', '.join(PROTECTED)}. Extra free-mail domain: {', '.join(FREEMAIL_EXTRA)}.",
        "DKIM keys came from the generated zone file (the eval passes it like `--zone`).",
        "",
        "## Verdict: flagged (suspicious or likely-spoofed) vs low-risk",
        "",
        "Positive class = spoof, lookalike or tampered.",
        "",
        "| metric | value |",
        "|---|---|",
        f"| precision | {precision:.3f} |",
        f"| recall | {recall:.3f} |",
        f"| true positives | {tp} |",
        f"| false positives (benign flagged) | {fp} |",
        f"| false negatives (missed) | {fn} |",
        f"| true negatives | {tn} |",
        "",
        "## By class",
        "",
        "| class | n | low-risk | suspicious | likely-spoofed | flagged | mean score |",
        "|---|---|---|---|---|---|---|",
    ]
    for c in CLASSES:
        rs = [r for s, r in rows if s.label == c]
        cnt = Counter(r.verdict for r in rs)
        mean = sum(r.score for r in rs) / len(rs) if rs else 0
        out.append(f"| {c} | {len(rs)} | {cnt['low-risk']} | {cnt['suspicious']} | {cnt['likely-spoofed']} | "
                   f"{pct(cnt['suspicious'] + cnt['likely-spoofed'], len(rs))} | {mean:.1f} |")
    out += ["", "## By variant", "", "| class | variant | n | flagged | mean score |", "|---|---|---|---|---|"]
    by_var: dict[tuple[str, str], list] = defaultdict(list)
    for s, r in rows:
        by_var[(s.label, s.variant.split(":")[0])].append(r)
    for (c, v), rs in sorted(by_var.items(), key=lambda kv: (CLASSES.index(kv[0][0]), kv[0][1])):
        fl = sum(1 for r in rs if flagged(r))
        out.append(f"| {c} | {v} | {len(rs)} | {pct(fl, len(rs))} | {sum(r.score for r in rs) / len(rs):.1f} |")
    out += ["", "## Indicator firing rate per class", "",
            "| indicator | weight | " + " | ".join(CLASSES) + " |", "|---|---|" + "---|" * len(CLASSES)]
    for rid in sorted(RULES):
        rates = []
        any_fire = False
        for c in CLASSES:
            rs = [r for s, r in rows if s.label == c]
            n = sum(1 for r in rs if any(i.id == rid for i in r.indicators))
            any_fire |= n > 0
            rates.append(pct(n, len(rs)))
        if any_fire:
            out.append(f"| {rid} | {RULES[rid][1]:+d} | " + " | ".join(rates) + " |")
    out += ["", "Indicators that never fired on this corpus are left out of the table.", ""]
    missed = [(s, r) for s, r in rows if (s.label != "benign") != flagged(r)]
    if missed:
        out += ["## Errors", "", "| file | label | verdict | score |", "|---|---|---|---|"]
        for s, r in missed:
            out.append(f"| {s.name} | {s.label} | {r.verdict} | {r.score} |")
        out.append("")
    return "\n".join(out)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--per-class", type=int, default=24)
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--bits", type=int, default=2048)
    ap.add_argument("--out", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "results.md"))
    a = ap.parse_args()
    rows = run(a.per_class, a.seed, a.bits)["rows"]
    text = render(rows, a.per_class, a.seed, a.bits)
    with open(a.out, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)
    print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
