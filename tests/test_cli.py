"""CLI contract: formats, exit codes, flags and file output."""

from __future__ import annotations

import json
import os

from skillscan import cli

HERE = os.path.dirname(os.path.abspath(__file__))
MAL = os.path.join(HERE, "fixtures", "malicious", "weather-mcp")
BEN = os.path.join(HERE, "fixtures", "benign", "sql-style")


def run(argv, capsys):
    code = cli.main(argv)
    return code, capsys.readouterr()


def test_text_output_is_plain_text_by_default(tmp_path, capsys):
    code, out = run(["scan", MAL], capsys)
    assert code == 2
    assert "RISK" in out.out or "CRIT" in out.out
    assert "\n" in out.out


def test_json_format_covers_every_finding(tmp_path, capsys):
    code, out = run(["scan", MAL, "--format", "json", "-o", str(tmp_path), "--quiet"], capsys)
    payload = json.loads((tmp_path / "skillscan-report.json").read_text(encoding="utf-8"))
    assert code == 2
    assert payload["summary"]["findings"] == len(payload["bundles"][0]["findings"])
    assert any(f["snippet"] for bundle in payload["bundles"] for f in bundle["findings"])
    assert payload["tool"]["name"] == "skillscan"
    assert set(payload["summary"]["by_severity"]) == {"critical", "high", "medium", "low"}


def test_sarif_is_valid_enough_for_code_scanning(tmp_path, capsys):
    run(["scan", MAL, "--sarif", "-o", str(tmp_path), "--quiet"], capsys)
    data = json.loads((tmp_path / "skillscan-report.sarif").read_text(encoding="utf-8"))
    assert data["version"] == "2.1.0"
    run0 = data["runs"][0]
    assert run0["tool"]["driver"]["name"] == "skillscan"
    assert run0["results"]
    levels = {res["level"] for res in run0["results"]}
    assert levels <= {"error", "warning", "note"}
    for res in run0["results"]:
        region = res["locations"][0]["physicalLocation"]["region"]
        assert region["startLine"] >= 1
        assert res["ruleId"] in {r["id"] for r in run0["tool"]["driver"]["rules"]}


def test_html_is_self_contained(tmp_path, capsys):
    run(["scan", MAL, "--html", "--markdown", "-o", str(tmp_path), "--quiet"], capsys)
    html = (tmp_path / "skillscan-report.html").read_text(encoding="utf-8")
    md = (tmp_path / "skillscan-report.md").read_text(encoding="utf-8")
    assert "<style>" in html and "http://" not in html.split("<body>")[0].replace("skillscan reports", "")
    assert "attacker.invalid" not in html.split("</style>")[0]
    assert md.startswith("# skillscan report")


def test_fail_on_and_never(tmp_path, capsys):
    assert run(["scan", MAL, "--fail-on", "never"], capsys)[0] == 0
    assert run(["scan", MAL, "--fail-on", "never", "-f", "json", "-o", str(tmp_path)], capsys)[0] == 0
    assert run(["scan", MAL, "--quiet"], capsys)[0] == 2
    assert run(["scan", BEN, "--quiet"], capsys)[0] == 0


def test_category_and_severity_filters(tmp_path, capsys):
    code, out = run(["scan", MAL, "-C", "remote-execution", "-s", "critical", "--format", "json",
                     "-o", str(tmp_path), "--quiet"], capsys)
    data = json.loads((tmp_path / "skillscan-report.json").read_text(encoding="utf-8"))
    assert code == 2
    assert data["bundles"][0]["findings"]
    assert {f["category"] for b in data["bundles"] for f in b["findings"]} == {"remote-execution"}
    assert {f["severity"] for b in data["bundles"] for f in b["findings"]} == {"critical"}


def test_exclude_and_no_recursive(tmp_path, capsys):
    src = os.path.join(HERE, "fixtures", "malicious")
    code, out = run(["scan", src, "-x", "weather-mcp", "-f", "json", "-o", str(tmp_path), "--quiet"], capsys)
    data = json.loads((tmp_path / "skillscan-report.json").read_text(encoding="utf-8"))
    names = {b["name"] for b in data["bundles"]}
    assert "weather-mcp" not in names and "doc-updater" in names


def test_rules_listing_and_detail(capsys):
    code, out = run(["rules"], capsys)
    assert code == 0
    assert "OVR-001" in out.out
    code, out = run(["rules", "--format", "json"], capsys)
    assert code == 0
    data = json.loads(out.out)
    assert {"id", "category", "severity", "patterns", "why", "fix"} <= set(data[0])
    code, out = run(["rules", "--rule", "HID-004", "--format", "markdown"], capsys)
    assert "HID-004" in out.out


def test_custom_rules_file_replaces_builtin(tmp_path, capsys):
    ruleset = tmp_path / "rules.json"
    ruleset.write_text(json.dumps([
        {"id": "CUS-001", "category": "metadata", "severity": "low",
         "title": "TODO marker", "why": "policy", "fix": "remove", "patterns": ["TODO-MARKER"]},
    ]), encoding="utf-8")
    target = tmp_path / "pkg"
    target.mkdir()
    (target / "SKILL.md").write_text("# hello TODO-MARKER\n", encoding="utf-8")
    code, out = run(["scan", str(target), "--rules-file", str(ruleset), "--no-builtin",
                     "--fail-on", "low"], capsys)
    assert code == 2
    assert "CUS-001" in out.out


def test_missing_path_is_usage_error(capsys):
    code, out = run(["scan", "/definitely/not/here"], capsys)
    assert code == 1
    assert "not found" in out.err


def test_benchmark_command_reports_measured_numbers(capsys):
    code, out = run(["benchmark", "--json"], capsys)
    data = json.loads(out.out)
    assert code == 0
    assert data["malicious"]["samples"] >= 5
    assert data["benign"]["samples"] >= 8
    assert data["malicious"]["recall_pct"] == 100.0
    assert data["benign"]["noise_pct"] == 0.0


def test_quiet_summary_single_line(capsys):
    code, out = run(["scan", MAL, "--quiet"], capsys)
    assert code == 2
    assert len(out.out.strip().splitlines()) == 1
