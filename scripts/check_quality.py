#!/usr/bin/env python3
"""CI gate for the two numbers the README advertises.

Exit 1 if detection drops or noise rises above the published thresholds, so a
rule edit cannot quietly make the tool worse.
"""
from __future__ import annotations

import json
import os
import sys
if __package__ in (None, ""):  # scripts are run as files, not imported
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _cli_util import force_utf8_streams  # noqa: E402


sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src"))

from skillscan.benchmark import run_benchmark  # noqa: E402

MIN_RECALL = 100.0     # every malicious sample must still be caught at high+
MAX_NOISE = 0.0        # no benign sample may be flagged at high+
MIN_RULE_COVERAGE = 20  # at least this many rules must have corpus evidence


def main() -> int:
    force_utf8_streams()
    outcome = run_benchmark()
    print(json.dumps({k: outcome[k] for k in
                      ("rules_total", "rules_with_evidence", "malicious", "benign")},
                     indent=2, ensure_ascii=False))
    recall = outcome["malicious"]["recall_pct"]
    noise = outcome["benign"]["noise_pct"]
    covered = outcome["rules_with_evidence"]
    failures = []
    if recall < MIN_RECALL:
        failures.append("recall %.1f%% < %.1f%% (missed: %s)"
                        % (recall, MIN_RECALL, ", ".join(outcome["malicious"]["missed"]) or "-"))
    if noise > MAX_NOISE:
        failures.append("noise %.1f%% > %.1f%% (noisy: %s)"
                        % (noise, MAX_NOISE, ", ".join(outcome["benign"]["flagged_samples"]) or "-"))
    if covered < MIN_RULE_COVERAGE:
        failures.append("only %d rules have corpus evidence (<%d)" % (covered, MIN_RULE_COVERAGE))
    for line in failures:
        print("FAIL:", line, file=sys.stderr)
    if failures:
        return 1
    print("OK: recall %.1f%%, noise %.1f%%, %d/%d rules with corpus evidence"
          % (recall, noise, covered, outcome["rules_total"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
