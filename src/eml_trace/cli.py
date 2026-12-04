"""Command line: analyze, hops, auth, dkim-verify, generate."""

from __future__ import annotations

import argparse
import contextlib
import os
import sys

from . import __version__
from .analyze import analyze
from .dkim import KeyStore, parse_zone_file, verify_message
from .indicators import Settings
from .output import text_auth, text_dkim, text_hops, to_json, to_sarif, to_text
from .parse import ParsedMessage, load_bytes
from .received import analyze_chain


def _read(path: str) -> ParsedMessage:
    if path == "-":
        return load_bytes(sys.stdin.buffer.read(), "stdin")
    with open(path, "rb") as fh:
        return load_bytes(fh.read(), os.path.basename(path))


def _keys(args) -> KeyStore | None:
    records = {}
    for z in args.zone or []:
        with open(z, encoding="utf-8") as fh:
            records.update(parse_zone_file(fh.read()))
    if not records and not args.dkim_key:
        return None
    return KeyStore(records, args.dkim_key)


def _settings(args) -> Settings:
    protected = tuple(p.strip().lower() for item in (args.protected or []) for p in item.split(",") if p.strip())
    extra = frozenset(p.strip().lower() for item in (args.freemail or []) for p in item.split(",") if p.strip())
    return Settings(protected, extra)


def _emit(text: str, out: str | None) -> None:
    if out:
        with open(out, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
        print(f"wrote {out}", file=sys.stderr)
    else:
        sys.stdout.write(text)


def _key_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--dkim-key", help='DKIM TXT record value, e.g. "v=DKIM1; k=rsa; p=MIIB..."')
    p.add_argument("--zone", action="append", help="local zone file with selector._domainkey TXT records")


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="eml-trace", description="Offline email header and authentication forensics. "
                                 "Never makes a network call or DNS query.")
    ap.add_argument("--version", action="version", version=f"eml-trace {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    a = sub.add_parser("analyze", help="full report with verdict")
    a.add_argument("files", nargs="+", help=".eml file(s), a text export, or - for pasted headers on stdin")
    a.add_argument("-f", "--format", choices=["text", "json", "sarif", "html"], default="text")
    a.add_argument("-o", "--output", help="write to this file (for several inputs with html, a directory)")
    a.add_argument("--protected", action="append", help="comma-separated domains to protect from lookalikes")
    a.add_argument("--freemail", action="append", help="extra free-mail provider domains")
    _key_args(a)

    h = sub.add_parser("hops", help="Received chain with per-hop delays")
    h.add_argument("file")
    h.add_argument("--json", action="store_true")

    au = sub.add_parser("auth", help="SPF / DKIM / DMARC alignment and ARC")
    au.add_argument("file")
    au.add_argument("--json", action="store_true")
    _key_args(au)

    d = sub.add_parser("dkim-verify", help="offline DKIM body-hash and signature check")
    d.add_argument("file")
    d.add_argument("--json", action="store_true")
    _key_args(d)

    g = sub.add_parser("generate", help="write a synthetic labeled corpus")
    g.add_argument("outdir")
    g.add_argument("--per-class", type=int, default=24)
    g.add_argument("--seed", type=int, default=7)
    g.add_argument("--bits", type=int, default=2048, help="test key size (default 2048)")
    return ap


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    for stream in (sys.stdout, sys.stderr):
        with contextlib.suppress(AttributeError, ValueError):
            stream.reconfigure(encoding="utf-8", errors="replace")
    try:
        return _run(args)
    except FileNotFoundError as exc:
        print(f"eml-trace: {exc}", file=sys.stderr)
        return 2


def _run(args) -> int:
    import json

    if args.cmd == "generate":
        from .generate import write_corpus

        samples = write_corpus(args.outdir, args.per_class, args.seed, args.bits)
        print(f"wrote {len(samples)} messages, labels.json and dkim-keys.zone to {args.outdir}")
        return 0
    if args.cmd == "hops":
        chain = analyze_chain(_read(args.file))
        _emit(json.dumps(chain.to_dict(), indent=2, sort_keys=True) + "\n" if args.json else text_hops(chain), None)
        return 0
    if args.cmd == "dkim-verify":
        results = verify_message(_read(args.file), _keys(args))
        if args.json:
            _emit(json.dumps([r.to_dict() for r in results], indent=2, sort_keys=True) + "\n", None)
        else:
            _emit(text_dkim(results), None)
        if not results:
            return 1
        bad = any(r.body_hash == "fail" or r.signature == "fail" for r in results)
        return 1 if bad else 0
    if args.cmd == "auth":
        rep = analyze(_read(args.file), _keys(args))
        if args.json:
            _emit(json.dumps(rep.auth.to_dict(), indent=2, sort_keys=True) + "\n", None)
        else:
            _emit(text_auth(rep.auth), None)
        return 0

    keys, settings = _keys(args), _settings(args)
    reports = [analyze(_read(f), keys, settings) for f in args.files]
    if args.format == "sarif":
        _emit(to_sarif(reports), args.output)
    elif args.format == "json":
        if len(reports) == 1:
            _emit(to_json(reports[0]), args.output)
        else:
            _emit("[\n" + ",\n".join(to_json(r).rstrip() for r in reports) + "\n]\n", args.output)
    elif args.format == "html":
        from .report_html import to_html

        if len(reports) == 1:
            _emit(to_html(reports[0]), args.output)
        else:
            outdir = args.output or "."
            os.makedirs(outdir, exist_ok=True)
            for r in reports:
                _emit(to_html(r), os.path.join(outdir, os.path.splitext(r.msg.source_name)[0] + ".html"))
    else:
        _emit("\n".join(to_text(r) for r in reports), args.output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
