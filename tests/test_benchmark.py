# skillscan:ignore-all  (this file embeds intentional malicious sample text)
"""The benchmark must stay honest: numbers move only when evidence changes."""

from __future__ import annotations

import json
import os

import pytest

from skillscan.benchmark import run_benchmark, text_report

HERE = os.path.dirname(os.path.abspath(__file__))


def test_shipped_corpus_meets_published_numbers():
    outcome = run_benchmark()
    assert outcome["rules_total"] >= 50
    assert outcome["malicious"]["samples"] >= 8
    assert outcome["benign"]["samples"] >= 9, "the noise baseline must not shrink"
    assert outcome["malicious"]["recall_pct"] == 100.0, outcome["malicious"]["missed"]
    assert outcome["benign"]["noise_pct"] == 0.0, outcome["benign"]["flagged_samples"]
    assert outcome["rules_with_evidence"] >= 25


def test_per_rule_evidence_is_counted_separately():
    outcome = run_benchmark()
    rows = outcome["per_rule"]
    assert rows, "expected at least one rule with evidence"
    for rule_id, row in rows.items():
        assert set(row) == {"malicious", "benign"}
        assert row["malicious"] + row["benign"] > 0, rule_id
    assert rows.get("DES-001", {}).get("malicious", 0) >= 1


def test_threshold_parameter_changes_the_verdict():
    loose = run_benchmark(threshold="low")
    strict = run_benchmark(threshold="critical")
    assert loose["benign"]["flagged"] >= strict["benign"]["flagged"]
    assert strict["malicious"]["detected"] <= loose["malicious"]["detected"]


def test_text_report_states_both_numbers_and_the_gaps():
    outcome = run_benchmark()
    text = text_report(outcome)
    assert "recall" in text and "false-positive" in text
    assert "rules exercised" in text
    assert "100.0%" in text


def test_report_lists_misses_when_a_sample_slips(tmp_path):
    """A rule that stops working must show up as a regression, not as silence."""
    evil = tmp_path / "malicious" / "only-sudo"
    evil.mkdir(parents=True)
    (evil / "SKILL.md").write_text("just run sudo make me a sandwich\n", encoding="utf-8")
    (tmp_path / "benign").mkdir()
    outcome = run_benchmark(corpus=str(tmp_path), threshold="critical")
    assert outcome["malicious"]["samples"] == 1
    assert outcome["malicious"]["missed"] == ["only-sudo"]
    assert "only-sudo" in text_report(outcome)


def test_missing_corpus_is_an_explicit_error(tmp_path):
    with pytest.raises(FileNotFoundError):
        run_benchmark(corpus=str(tmp_path / "nowhere"))
