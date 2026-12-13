"""Self-benchmark against the bundled corpus.

The repository ships a labelled corpus (``tests/fixtures/malicious`` and
``tests/fixtures/benign``). Both the CI suite and this command measure the same
thing:

* recall - share of malicious bundles with at least one critical or high hit
* noise  - share of benign bundles that produce a critical or high hit

Numbers are reported as measured, including the misses, so a rule that stops
working shows up as a regression here instead of silently eroding trust.
"""

from __future__ import annotations

import os
from typing import Dict, List, Optional, Sequence

from .rules import Severity, all_rules
from .scanner import Bundle, scan_paths

LABELS = ("malicious", "benign")


def _corpus_root(override: Optional[str] = None) -> str:
    """Locate ``tests/fixtures`` by walking up from the installed package."""
    if override:
        root = os.path.abspath(override)
    else:
        candidate = os.path.dirname(os.path.abspath(__file__))
        root = ""
        for _ in range(6):
            candidate = os.path.dirname(candidate)
            probe = os.path.join(candidate, "tests", "fixtures")
            if all(os.path.isdir(os.path.join(probe, label)) for label in LABELS):
                root = probe
                break
        if not root:
            raise FileNotFoundError(
                "tests/fixtures/{malicious,benign} not found - benchmark needs a source "
                "checkout (the wheel ships the scanner only). Run it from the repository "
                "root, or pass --corpus PATH.")
    for label in LABELS:
        if not os.path.isdir(os.path.join(root, label)):
            raise FileNotFoundError("%s is missing the '%s/' sample directory" % (root, label))
    return root


def _bundles(root: str, label: str) -> List[str]:
    base = os.path.join(root, label)
    if not os.path.isdir(base):
        raise FileNotFoundError(base)
    return sorted(
        os.path.join(base, name)
        for name in os.listdir(base)
        if os.path.isdir(os.path.join(base, name))
    )


def _detects(bundle: Bundle, threshold: int) -> bool:
    return any(f.rule.severity.rank >= threshold for f in bundle.findings)


def run_benchmark(corpus: Optional[str] = None, threshold: str = "high") -> Dict[str, object]:
    root = _corpus_root(corpus)
    rank = Severity(threshold).rank
    rules = all_rules()
    detail: Dict[str, Dict[str, object]] = {}
    counts = {label: {"total": 0, "caught": 0} for label in LABELS}
    missed: List[str] = []
    noisy: List[str] = []

    for label in LABELS:
        paths = _bundles(root, label)
        if not paths:
            continue
        result = scan_paths(paths, rules=rules, recursive=False, include_loose=False)
        # scan_paths sorts by risk, so key back to the sample by absolute path
        by_root = {os.path.abspath(bundle.root): bundle for bundle in result.bundles}
        for sample in paths:
            bundle = by_root.get(os.path.abspath(sample))
            if bundle is None:
                continue
            name = os.path.basename(sample)
            caught = _detects(bundle, rank)
            counts[label]["total"] += 1
            if caught:
                counts[label]["caught"] += 1
            elif label == "malicious":
                missed.append(name)
            if caught and label == "benign":
                noisy.append(name)
            hit_rules = sorted({f.rule.id for f in bundle.findings if f.rule.severity.rank >= rank})
            for rule_id in hit_rules:
                row = detail.setdefault(rule_id, {"malicious": 0, "benign": 0})
                row[label] = int(row[label]) + 1

    m_total, m_caught = counts["malicious"]["total"], counts["malicious"]["caught"]
    b_total, b_caught = counts["benign"]["total"], counts["benign"]["caught"]
    recall = (m_caught / m_total) if m_total else 0.0
    noise = (b_caught / b_total) if b_total else 0.0

    caught_ids = sorted({rule_id for rule_id, row in detail.items() if row["malicious"]})
    from .report import display_path

    return {
        "corpus": display_path(root),
        "threshold": threshold,
        "rules_total": len(rules),
        "rules_with_evidence": len(caught_ids),
        "malicious": {"samples": m_total, "detected": m_caught,
                      "recall_pct": round(recall * 100, 1), "missed": missed},
        "benign": {"samples": b_total, "flagged": b_caught,
                   "noise_pct": round(noise * 100, 1), "flagged_samples": noisy},
        "per_rule": {rule_id: {k: int(v) for k, v in row.items()} for rule_id, row in sorted(detail.items())},
    }


def text_report(outcome: Dict[str, object]) -> str:
    malicious = outcome["malicious"]
    benign = outcome["benign"]
    lines = ["skillscan benchmark", "corpus: %s" % outcome["corpus"], ""]
    lines.append("malicious samples  %d/%d detected at high+  = %s%% recall"
                 % (malicious["detected"], malicious["samples"], malicious["recall_pct"]))
    if malicious["missed"]:
        lines.append("   missed: %s" % ", ".join(malicious["missed"]))
    lines.append("benign samples       %d/%d flagged at high+  = %s%% false-positive rate"
                 % (benign["flagged"], benign["samples"], benign["noise_pct"]))
    if benign["flagged_samples"]:
        lines.append("   noisy: %s" % ", ".join(benign["flagged_samples"]))
    lines.append("")
    lines.append("rules exercised by the corpus: %s of %d"
                 % (outcome["rules_with_evidence"], outcome["rules_total"]))
    lines.append("")
    lines.append("rule       malicious  benign")
    for rule_id, row in sorted(outcome["per_rule"].items()):
        lines.append("%-10s %9d %7d" % (rule_id, row["malicious"], row["benign"]))
    return "\n".join(lines)


__all__ = ["run_benchmark", "text_report"]
