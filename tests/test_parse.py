from eml_trace.parse import decode_words, load_bytes, parse_address


def test_folding_and_line_numbers():
    msg = load_bytes(b"Subject: one\r\n two\r\n\tthree\r\nFrom: a@example.com\r\n\r\nbody\r\n")
    assert msg.get("Subject").unfolded == "one two\tthree"
    assert msg.get("Subject").raw == "Subject: one\r\n two\r\n\tthree"
    assert msg.get("From").line == 4
    assert msg.body == b"body\r\n"


def test_lf_only_input_normalized():
    msg = load_bytes(b"From: a@example.com\nSubject: x\n\nline1\nline2\n")
    assert msg.body == b"line1\r\nline2\r\n"
    assert len(msg.headers) == 2


def test_rfc2047():
    assert decode_words("=?utf-8?B?SGVsbG8gV29ybGQ=?=") == "Hello World"
    assert decode_words("=?iso-8859-1?Q?caf=E9?= time") == "café time"
    assert decode_words("=?utf-8?Q?a?= =?utf-8?Q?b?=") == "ab"  # whitespace between encoded words is dropped
    assert decode_words("=?bogus-charset?Q?x?=") in ("x", "=?bogus-charset?Q?x?=")
    assert decode_words("plain") == "plain"


def test_encoded_display_name():
    addr = parse_address("=?utf-8?B?QmlsbGluZyBUZWFt?= <billing@example.com>")
    assert addr.display == "Billing Team"
    assert addr.domain == "example.com"


def test_mbox_line_and_bom_and_headers_only():
    msg = load_bytes(b"\xef\xbb\xbfFrom sender@example.com Mon Mar  2 10:00:00 2026\nFrom: a@example.com\nTo: b@example.net\n")
    assert msg.headers_only
    assert [h.name for h in msg.headers] == ["From", "To"]
    assert any("mbox" in n for n in msg.notes)


def test_garbage_lines_skipped():
    msg = load_bytes(b"From: a@example.com\nthis is not a header\nTo: b@example.net\n\nx")
    assert [h.name for h in msg.headers] == ["From", "To"]
    assert msg.notes


def test_pasted_headers_with_leading_blank_lines():
    msg = load_bytes(b"\n\n  \nReceived: from a.example.org by b.example.net; Mon, 2 Mar 2026 10:00:00 +0000\nFrom: a@example.org\n")
    assert [h.name for h in msg.headers] == ["Received", "From"]


def test_raw_bytes_round_trip():
    raw = "Subject: café\r\n".encode() + b"From: a@example.com\r\n\r\nx"
    msg = load_bytes(raw)
    from eml_trace.parse import s2b

    assert s2b(msg.get("Subject").raw) == "Subject: café".encode()
