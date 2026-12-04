# eml-trace evaluation (synthetic corpus)

**Read this first.** Every message here is synthetic, made by `eml_trace.generate`. The same author wrote
the generator and the analyzer, so the corpus contains exactly the patterns the analyzer was built to
find. Treat these numbers as a regression check and a demo of the reasoning, not as an estimate of how it
does on real mail. Verdict thresholds and weights were set by hand and then checked on this corpus, which
inflates the scores further.

Corpus: 96 messages, 24 per class, seed 7, 2048-bit runtime TEST key.
Protected domains: billing.example.com, accounts.example.org, support.example.net. Extra free-mail domain: webmail.example.org.
DKIM keys came from the generated zone file (the eval passes it like `--zone`).

## Verdict: flagged (suspicious or likely-spoofed) vs low-risk

Positive class = spoof, lookalike or tampered.

| metric | value |
|---|---|
| precision | 0.942 |
| recall | 0.903 |
| true positives | 65 |
| false positives (benign flagged) | 4 |
| false negatives (missed) | 7 |
| true negatives | 20 |

## By class

| class | n | low-risk | suspicious | likely-spoofed | flagged | mean score |
|---|---|---|---|---|---|---|
| benign | 24 | 20 | 0 | 4 | 17% | 14.2 |
| spoof | 24 | 4 | 0 | 20 | 83% | 65.4 |
| lookalike | 24 | 3 | 18 | 3 | 88% | 34.6 |
| tampered | 24 | 0 | 18 | 6 | 100% | 43.8 |

## By variant

| class | variant | n | flagged | mean score |
|---|---|---|---|---|
| benign | forwarded-arc | 4 | 0% | 15.0 |
| benign | forwarded-no-arc | 4 | 100% | 70.0 |
| benign | freemail-personal | 4 | 0% | 0.0 |
| benign | newsletter | 4 | 0% | 0.0 |
| benign | personal | 4 | 0% | 0.0 |
| benign | transactional | 4 | 0% | 0.0 |
| spoof | compromised-account | 4 | 0% | 0.0 |
| spoof | display-name | 5 | 100% | 73.0 |
| spoof | exact-domain | 5 | 100% | 88.0 |
| spoof | forged-hops | 5 | 100% | 99.0 |
| spoof | freemail-impersonation | 5 | 100% | 54.0 |
| lookalike | digit-swap | 9 | 100% | 33.9 |
| lookalike | edit-distance | 6 | 100% | 32.5 |
| lookalike | embedded | 3 | 100% | 45.0 |
| lookalike | punycode | 3 | 100% | 65.0 |
| lookalike | unprotected-target | 3 | 0% | 0.0 |
| tampered | footer-appended | 6 | 100% | 80.0 |
| tampered | footer-appended-ar-pass | 6 | 100% | 40.0 |
| tampered | length-tag-append | 6 | 100% | 25.0 |
| tampered | subject-changed | 6 | 100% | 30.0 |

## Indicator firing rate per class

| indicator | weight | benign | spoof | lookalike | tampered |
|---|---|---|---|---|---|
| arc_rescue | -15 | 17% | 0% | 0% | 0% |
| attachment_archive | +5 | 0% | 8% | 0% | 0% |
| attachment_double_ext | +30 | 0% | 8% | 0% | 0% |
| attachment_executable | +25 | 0% | 8% | 0% | 0% |
| attachment_macro | +15 | 0% | 8% | 0% | 0% |
| base64_html_only | +10 | 0% | 21% | 0% | 0% |
| display_name_brand | +20 | 0% | 21% | 0% | 0% |
| display_name_spoof | +30 | 0% | 21% | 0% | 0% |
| dkim_body_hash_fail | +25 | 17% | 0% | 0% | 50% |
| dkim_fail | +15 | 17% | 0% | 0% | 25% |
| dkim_missing | +5 | 0% | 42% | 0% | 0% |
| dkim_signature_fail | +30 | 0% | 0% | 0% | 25% |
| dkim_unsigned_append | +25 | 0% | 0% | 0% | 25% |
| dmarc_aligned_pass | -15 | 67% | 58% | 100% | 25% |
| dmarc_fail | +25 | 33% | 42% | 0% | 25% |
| freemail_impersonation | +15 | 0% | 21% | 0% | 0% |
| hop_helo_mismatch | +5 | 0% | 42% | 0% | 0% |
| hop_impossible_order | +15 | 0% | 21% | 0% | 0% |
| hop_private_odd | +10 | 0% | 21% | 0% | 0% |
| link_ip_literal | +15 | 0% | 58% | 0% | 75% |
| link_lookalike | +25 | 0% | 0% | 58% | 0% |
| link_punycode | +10 | 0% | 0% | 12% | 0% |
| link_text_mismatch | +20 | 0% | 58% | 0% | 0% |
| lookalike_domain | +35 | 0% | 0% | 88% | 0% |
| punycode_domain | +10 | 0% | 0% | 12% | 0% |
| reply_to_divergence | +15 | 0% | 58% | 0% | 0% |
| return_path_mismatch | +5 | 50% | 42% | 0% | 0% |
| spf_fail | +20 | 0% | 25% | 0% | 0% |
| spf_softfail | +10 | 0% | 4% | 0% | 0% |
| xmailer_anomaly | +10 | 0% | 29% | 0% | 0% |

Indicators that never fired on this corpus are left out of the table.

## Errors

| file | label | verdict | score |
|---|---|---|---|
| benign/005-forwarded-no-arc.eml | benign | likely-spoofed | 70 |
| benign/011-forwarded-no-arc.eml | benign | likely-spoofed | 70 |
| benign/017-forwarded-no-arc.eml | benign | likely-spoofed | 70 |
| benign/023-forwarded-no-arc.eml | benign | likely-spoofed | 70 |
| spoof/004-compromised-account.eml | spoof | low-risk | 0 |
| spoof/009-compromised-account.eml | spoof | low-risk | 0 |
| spoof/014-compromised-account.eml | spoof | low-risk | 0 |
| spoof/019-compromised-account.eml | spoof | low-risk | 0 |
| lookalike/007-unprotected-target.eml | lookalike | low-risk | 0 |
| lookalike/015-unprotected-target.eml | lookalike | low-risk | 0 |
| lookalike/023-unprotected-target.eml | lookalike | low-risk | 0 |
