import json
import re

import pytest

from conftest import build
from eml_trace.cli import main
from eml_trace.generate import CLASSES, build_corpus


@pytest.fixture(scope="module")
def corpus():
    return build_corpus(per_class=6, seed=3, bits=1024)


def test_corpus_deterministic(corpus):
    again, _ = build_corpus(per_class=6, seed=3, bits=1024)
    assert [s.data for s in corpus[0]] == [s.data for s in again]
    assert {s.label for s in corpus[0]} == set(CLASSES)


def test_corpus_uses_only_placeholder_names(corpus):
    allowed_ip = re.compile(r"^(192\.0\.2\.|198\.51\.100\.|203\.0\.113\.|127\.0\.0\.1$|10\.20\.30\.40$)")
    for s in corpus[0]:
        text = s.data.decode("utf-8", "replace")
        for addr in re.findall(r"[\w.+-]+@([\w.-]+)", text):
            assert addr.rstrip(".").endswith(("example.com", "example.net", "example.org")), (s.name, addr)
        for ip in re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", text):
            if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", ip) and not ip.startswith(("15.", "8.")):
                assert allowed_ip.match(ip), (s.name, ip)
        for v6 in re.findall(r"\[(?:IPv6:)?([0-9a-f:]+::[0-9a-f]*)\]", text):
            assert v6.startswith("2001:db8:"), v6


def test_generate_command(tmp_path):
    assert main(["generate", str(tmp_path), "--per-class", "2", "--bits", "1024"]) == 0
    labels = json.loads((tmp_path / "labels.json").read_text(encoding="utf-8"))
    assert len(labels["samples"]) == 8
    zone = (tmp_path / "dkim-keys.zone").read_text(encoding="utf-8")
    assert "TEST KEY" in zone and "PRIVATE" not in zone.upper().replace("PRIVATE KEY WAS NEVER", "")
    first = tmp_path / labels["samples"][0]["file"]
    assert first.exists()


def test_cli_commands(tmp_path, capsys):
    main(["generate", str(tmp_path), "--per-class", "4", "--bits", "1024"])
    labels = json.loads((tmp_path / "labels.json").read_text(encoding="utf-8"))
    tampered = next(s["file"] for s in labels["samples"] if s["variant"] == "subject-changed")
    path, zone = str(tmp_path / tampered), str(tmp_path / "dkim-keys.zone")

    assert main(["dkim-verify", path, "--zone", zone]) == 1
    out = capsys.readouterr().out
    assert "signature:      FAIL" in out and "body hash:      PASS" in out

    benign = next(s["file"] for s in labels["samples"] if s["variant"] == "personal")
    assert main(["dkim-verify", str(tmp_path / benign), "--zone", zone]) == 0
    assert main(["hops", path]) == 0
    assert "Received chain" in capsys.readouterr().out
    assert main(["hops", path, "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["hops"]
    assert main(["auth", path, "--json", "--zone", zone]) == 0
    assert "spf" in json.loads(capsys.readouterr().out)

    out_html = tmp_path / "r.html"
    assert main(["analyze", path, "-f", "html", "-o", str(out_html), "--zone", zone,
                 "--protected", "billing.example.com"]) == 0
    assert out_html.read_text(encoding="utf-8").startswith("<!doctype html>")
    assert main(["analyze", path, str(tmp_path / benign), "-f", "sarif"]) == 0
    assert json.loads(capsys.readouterr().out)["version"] == "2.1.0"
    assert main(["analyze", path, str(tmp_path / benign), "-f", "json"]) == 0
    assert len(json.loads(capsys.readouterr().out)) == 2
    assert main(["analyze", path]) == 0
    assert "VERDICT" in capsys.readouterr().out


def test_cli_key_value_and_stdin(tmp_path, monkeypatch, capsys):
    import io
    import sys

    data = build()
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(data)))
    assert main(["analyze", "-", "-f", "json"]) == 0
    assert json.loads(capsys.readouterr().out)["source"] == "stdin"
    assert main(["analyze", str(tmp_path / "missing.eml")]) == 2
