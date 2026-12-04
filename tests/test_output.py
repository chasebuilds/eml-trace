import json

from conftest import build, run
from eml_trace.analyze import analyze
from eml_trace.indicators import RULES, Settings
from eml_trace.output import to_json, to_sarif, to_text
from eml_trace.parse import load_bytes
from eml_trace.report_html import to_html

SPOOF = {"From": '"ceo@example.org" <x@biling.example.com>', "Reply-To": "<p@example.org>"}


def test_sarif_shape():
    rep = run(SPOOF)
    doc = json.loads(to_sarif([rep]))
    assert doc["version"] == "2.1.0"
    assert "sarif" in doc["$schema"]
    run_ = doc["runs"][0]
    driver = run_["tool"]["driver"]
    assert driver["name"] == "eml-trace"
    rule_ids = [r["id"] for r in driver["rules"]]
    assert rule_ids == sorted(RULES)
    assert run_["results"], "spoof should produce results"
    for res in run_["results"]:
        assert res["ruleId"] in rule_ids
        assert driver["rules"][res["ruleIndex"]]["id"] == res["ruleId"]
        assert res["level"] in ("error", "warning", "note")
        assert res["message"]["text"]
        loc = res["locations"][0]["physicalLocation"]
        assert loc["artifactLocation"]["uri"] == "t.eml"
        if "region" in loc:
            assert loc["region"]["startLine"] >= 1
    # mitigating (negative-weight) indicators are not reported as SARIF results
    assert all(r["properties"]["weight"] > 0 for r in run_["results"])


def test_sarif_from_line_points_at_from_header():
    rep = run(SPOOF)
    doc = json.loads(to_sarif([rep]))
    res = next(r for r in doc["runs"][0]["results"] if r["ruleId"] == "display_name_spoof")
    line = res["locations"][0]["physicalLocation"]["region"]["startLine"]
    assert rep.msg.headers[line - 1].name == "From"


def test_json_is_deterministic():
    data = build(SPOOF)
    a = to_json(analyze(load_bytes(data, "t.eml"), None, Settings(("billing.example.com",))))
    b = to_json(analyze(load_bytes(data, "t.eml"), None, Settings(("billing.example.com",))))
    assert a == b
    assert to_html(run(SPOOF)) == to_html(run(SPOOF))
    assert to_sarif([run(SPOOF)]) == to_sarif([run(SPOOF)])


def test_json_has_weights_and_note():
    d = json.loads(to_json(run()))
    assert "heuristic" in d["verdict"]["note"]
    assert set(d["weights"]) == set(RULES)


def test_text_report():
    t = to_text(run(SPOOF))
    assert "VERDICT:" in t and "heuristic" in t and "Lookalike domain" in t


def test_html_escapes_hostile_content():
    evil = '</script><script>alert(1)</script><img src=x onerror=alert(2)>'
    rep = run({"Subject": evil, "From": f'"{evil}" <x@example.com>'})
    page = to_html(rep)
    assert "<script>alert(1)" not in page
    data_block = page.split('<script id="data" type="application/json">')[1].split("</script>")[0]
    assert "<" not in data_block and ">" not in data_block
    assert page.count("</script>") == 2  # the data block and the app script only
    assert "Content-Security-Policy" in page
    assert "fonts.googleapis" not in page and "http://" not in page.split("<body>")[0]


def test_html_has_views():
    page = to_html(run())
    for view in ("overview", "auth", "hops", "indicators", "headers"):
        assert f'data-view="{view}"' in page
    assert "backdrop-filter" in page
    assert "<svg" in page or "svg viewBox" in page
