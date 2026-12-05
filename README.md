# eml-trace

Offline email header and authentication forensics for suspicious messages.

Give it a `.eml` file (or a text export, or headers pasted on stdin) and it tells you where the message really came from, whether its SPF, DKIM and DMARC results hold up, and which phishing tricks it uses. It never makes a network call or a DNS query.

It is a companion to [phishscope](https://github.com/chasebuilds/phishscope) (URL classifier) and [dns-zone-lint](https://github.com/chasebuilds/dns-zone-lint) (SPF/DMARC record linter).

![eml-trace HTML report, verdict view](docs/report-overview.png)

| Hop timeline | Alignment and offline DKIM |
|---|---|
| ![hop timeline with a forged, out-of-order hop](docs/report-hops.png) | ![alignment card for a mailing-list forward rescued by ARC](docs/report-auth.png) |

The screenshots are of synthetic messages from the built-in generator: a spoof with forged lower `Received` lines (left) and a mailing-list forward whose author signature broke when the list added a footer, vouched for by ARC (right).

## What it checks

**Received chain.** Parses each `Received` header (from / by / with / id / for, HELO, the reverse-DNS name and IP the server recorded) in the shapes Postfix, Sendmail, Exim, Exchange, qmail and big webmail relays write. Dates are parsed in RFC 5322, obsolete two-digit-year, named-zone, asctime and ISO 8601 forms. Hops are ordered oldest first with per-hop delays, and it flags:

- clock skew and impossible ordering (a later hop stamped well before an earlier one);
- private or reserved IPs in odd positions (a private address between internet hops);
- HELO names that do not match the reverse DNS name the server wrote down (as stated in the header, no lookups).

**Authentication.** Reads `Authentication-Results` (RFC 8601), `ARC-Seal`, `ARC-Message-Signature` and `ARC-Authentication-Results` (RFC 8617) and `Received-SPF`, then works out alignment itself:

- SPF alignment: RFC5322.From domain vs the envelope domain (`smtp.mailfrom`, else Return-Path);
- DKIM alignment: From domain vs each signature's `d=`;
- relaxed and strict mode, with an organizational-domain heuristic from a small bundled **subset** of the Public Suffix List;
- ARC: instance numbering, one of each header per set, `cv=` rules. This is a structural check; ARC signatures are not verified.

**Offline DKIM verification** (RFC 6376):

- simple and relaxed header and body canonicalization, written from the RFC;
- the `bh=` body hash, reported separately from the signature;
- RSA-SHA256 (and legacy RSA-SHA1, flagged as obsolete) with a pure-Python PKCS#1 v1.5 verify using `pow()`; if the optional `cryptography` package is installed, every RSA result is cross-checked against it and any disagreement is reported;
- Ed25519-SHA256 only when `cryptography` is installed;
- the `l=` body-length tag: how many bytes are unsigned and why that matters (anyone in the path can append a new message below the signed part and the signature still passes).

The public key comes from you, never from DNS: pass the selector's TXT record value with `--dkim-key "v=DKIM1; k=rsa; p=..."` or point `--zone` at a local zone file. Without a key, the body hash is still checked.

**Phishing indicators.** Display name hiding another address, display name using a protected brand, lookalike domains (a bundled confusables **subset**, punycode, edit distance to your `--protected` list, protected domain embedded as a subdomain), Reply-To divergence, Return-Path mismatch, free-mail senders posing as organizations and free-mail relays in the chain, missing or mismatched Message-ID, X-Mailer anomalies, base64 HTML-only bodies, risky attachments (double extensions, right-to-left override, executables, macro-capable documents, archives), and links (extracted only, never fetched) whose visible text names a different site, point at raw IPs, punycode hosts or lookalikes.

## Install

Python 3.11 or newer. The core uses only the standard library.

```
pip install .                  # core
pip install ".[crypto]"        # adds the cryptography cross-check and Ed25519
pip install -e ".[dev]"        # tests and ruff
```

## Usage

```
eml-trace analyze message.eml
eml-trace analyze message.eml --protected example.com,billing.example.com -f html -o report.html
eml-trace analyze a.eml b.eml -f sarif -o findings.sarif
eml-trace analyze message.eml -f json
eml-trace hops message.eml
eml-trace auth message.eml --zone keys.zone
eml-trace dkim-verify message.eml --dkim-key "v=DKIM1; k=rsa; p=MIIBIjANBg..."
eml-trace generate ./corpus --per-class 24 --seed 7
```

Paste headers from a "show original" view: `eml-trace analyze -` and paste, then end input (Ctrl+D, or Ctrl+Z then Enter on Windows).

`dkim-verify` exits 1 when any body hash or signature fails, 0 otherwise. Text output is the default; `json` and `html` are deterministic for the same input and options.

### Saving a message as .eml

Mail clients differ and move menus around, so this is general guidance:

- **Desktop clients** (Thunderbird, Apple Mail, Outlook on the desktop): open the message and use *Save As* or *File > Save*, choosing the `.eml` or "raw message source" format. Dragging a message to a folder usually produces an `.eml` too. Outlook may save `.msg` by default; choose a text or `.eml` format instead, or copy the headers from the message properties.
- **Webmail**: look for *Show original*, *View message source* or *Download message* in the message's menu. Downloading gives a full `.eml`; *Show original* lets you copy the headers to paste into `eml-trace analyze -`.
- Forwarding a suspicious message to yourself rewrites its headers. Save the original instead.

## The verdict and the score

The score is a **heuristic**: the sum of fixed, published weights for every indicator that fired, clamped to 0 to 100. It is explainable (every point has a listed reason) but it is not a probability and it was not fitted to real mail.

| score | verdict |
|---|---|
| 50 and up | Likely spoofed or malicious |
| 20 to 49 | Suspicious, check before acting |
| below 20 | No strong signs of spoofing |

Two indicators subtract points: an aligned SPF or DKIM pass (-15), and an intact ARC chain whose first hop recorded DMARC pass for a message that failed at the end (-15). When ARC explains a broken author signature, that DKIM failure is not counted again.

<details>
<summary>All weights</summary>

| indicator | weight | severity | meaning |
|---|---|---|---|
| `lookalike_domain` | +35 | high | Lookalike domain |
| `attachment_double_ext` | +30 | high | Attachment with a double extension |
| `display_name_spoof` | +30 | high | Display name hides another address |
| `dkim_signature_fail` | +30 | high | DKIM signature invalid |
| `attachment_executable` | +25 | high | Executable or script attachment |
| `dkim_body_hash_fail` | +25 | high | DKIM body hash mismatch |
| `dkim_unsigned_append` | +25 | high | Unsigned text after the l= limit |
| `dmarc_fail` | +25 | high | DMARC failed (reported) |
| `link_lookalike` | +25 | high | Link to a lookalike domain |
| `multiple_from` | +25 | high | More than one From header |
| `display_name_brand` | +20 | high | Display name uses a protected brand |
| `dmarc_unaligned` | +20 | high | No aligned authentication |
| `link_text_mismatch` | +20 | high | Link text shows a different site |
| `spf_fail` | +20 | high | SPF failed |
| `attachment_macro` | +15 | medium | Macro-capable document |
| `dkim_fail` | +15 | medium | DKIM failed (reported) |
| `freemail_impersonation` | +15 | medium | Free-mail sender posing as an organization |
| `hop_impossible_order` | +15 | medium | Impossible hop order |
| `link_ip_literal` | +15 | medium | Link to a raw IP address |
| `reply_to_divergence` | +15 | medium | Reply-To goes elsewhere |
| `arc_broken` | +10 | medium | ARC chain broken |
| `base64_html_only` | +10 | medium | Base64 HTML-only body |
| `dkim_length_tag` | +10 | medium | DKIM l= tag in use |
| `freemail_in_chain` | +10 | medium | Free-mail provider in the relay chain |
| `hop_private_odd` | +10 | medium | Private or reserved IP in an odd position |
| `link_punycode` | +10 | medium | Link to a punycode host |
| `message_id_missing` | +10 | medium | Message-ID missing |
| `punycode_domain` | +10 | medium | Punycode sender domain |
| `spf_softfail` | +10 | medium | SPF soft-failed |
| `xmailer_anomaly` | +10 | medium | Unusual X-Mailer |
| `attachment_archive` | +5 | low | Archive attachment |
| `auth_missing` | +5 | low | No authentication headers |
| `date_missing` | +5 | low | Date header missing |
| `dkim_missing` | +5 | low | No DKIM signature |
| `hop_clock_skew` | +5 | low | Clock skew in the chain |
| `hop_helo_mismatch` | +5 | low | HELO does not match reverse DNS |
| `message_id_mismatch` | +5 | low | Message-ID domain differs |
| `return_path_mismatch` | +5 | low | Return-Path differs from From |
| `spf_missing` | +3 | low | No SPF result |
| `arc_rescue` | -15 | info | ARC vouches for a forwarded message |
| `dmarc_aligned_pass` | -15 | info | Aligned authentication passed |

The same table, with a sentence per indicator, is in every JSON report under `weights` and in the HTML report's Indicators view.
</details>

## Evaluation

`python eval/run_eval.py` builds a labeled synthetic corpus in memory and writes [eval/results.md](eval/results.md). Default run: 96 messages, 24 per class, seed 7, a 2048-bit runtime test key, protected domains `billing.example.com`, `accounts.example.org`, `support.example.net`.

**Be skeptical of these numbers.** The corpus is synthetic, and the same author wrote the generator and the analyzer, so it contains exactly the patterns the analyzer was built to catch. The weights and thresholds were set by hand and then checked on this corpus. This is a regression test and a demonstration, not an estimate of real-world accuracy.

Flagged means *suspicious* or *likely spoofed*; positive class is spoof, lookalike or tampered.

| metric | value |
|---|---|
| precision | 0.942 |
| recall | 0.903 |
| true / false positives | 65 / 4 |
| false negatives / true negatives | 7 / 20 |

| class | n | flagged | mean score |
|---|---|---|---|
| benign | 24 | 17% | 14.2 |
| spoof | 24 | 83% | 65.4 |
| lookalike | 24 | 88% | 34.6 |
| tampered | 24 | 100% | 43.8 |

The corpus includes cases built to fail, so the limits show up in the numbers:

- **Forwarded without ARC** (all 4 benign false positives): a mailing list that adds a footer breaks the author's DKIM and DMARC, and with no ARC there is nothing in the headers to tell that apart from tampering.
- **Compromised account** (4 missed spoofs): a real, authenticated account sending a plain-text lure. Every header is honest, so header forensics cannot see it.
- **Unprotected target** (3 missed lookalikes): a lookalike of a domain that is not on your `--protected` list has no target to be compared against.

Per-indicator firing rates for each class are in [eval/results.md](eval/results.md).

## Limits

- **No DNS.** SPF cannot be re-evaluated, only read from `Authentication-Results` or `Received-SPF`. The published DMARC policy and alignment mode are unknown, so alignment is shown in both relaxed and strict mode. DKIM keys must be supplied by you.
- **Headers can be forged below the first trusted hop.** Only the `Received` and `Authentication-Results` lines added by servers you control are reliable; everything below them was written by whoever sent the message. The tool reads the topmost `Authentication-Results` and warns when there are several from different servers.
- **The public suffix list is a subset.** Organizational domains for suffixes that are not bundled will come out one label short. The confusables table is also a subset of Unicode TR39.
- **ARC is checked for structure only.** ARC signatures are not verified.
- **It is not a replacement for a mail gateway.** It does not scan attachments for malware, follow links, check reputation, or see the whole mail stream. It is a tool for looking closely at one message.
- **The score is a heuristic** with hand-set weights, checked only on synthetic data from the same author.

## Safety and privacy

- No network access anywhere in the code or tests. Links are extracted from the body as text and never fetched.
- The HTML report is one self-contained file: no web fonts, no CDN, and a Content-Security-Policy that blocks network loads. All message content is escaped, since it is attacker-controlled.
- The generator and tests use only `example.com`, `example.net` and `example.org` addresses (RFC 2606), documentation IP ranges (RFC 5737, RFC 3849), loopback and one RFC 1918 address for the forged-hop case.
- **No private key is stored in this repository.** The generator makes a test RSA key in memory at run time from a seeded, non-cryptographic random generator, so the corpus is reproducible. These are test keys, never use them for anything. Only the public half is written, to the corpus's `dkim-keys.zone`.

## Development

```
pip install -e ".[dev]"
ruff check .
pytest -q
python eval/run_eval.py
```

The tests cover Received parsing across MTA shapes, date parsing, RFC 6376 canonicalization vectors, DKIM verify positive and negative (tampered header, tampered body, `l=`, wrong and revoked keys, a signature made by the `cryptography` package and checked by the pure-Python path), alignment truth tables, confusables, every indicator positive and negative, SARIF shape, determinism, and a seeded fuzz test that feeds malformed headers through every stage and renderer. CI runs ruff and pytest on Ubuntu and Windows with Python 3.11 and 3.14, with `cryptography` installed so the cross-check tests run.

## Related projects

- [dmarc-lens](https://github.com/chasebuilds/dmarc-lens): reads DMARC aggregate reports to see who sends as your domain and when it is safe to move to reject.
- [pcap-lite](https://github.com/chasebuilds/pcap-lite): from-scratch PCAP/PCAPNG parser with DNS, beacon and scan triage

## License

MIT, see [LICENSE](LICENSE).
