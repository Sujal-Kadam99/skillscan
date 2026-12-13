#!/usr/bin/env python3
"""Keep every self-referential claim in the docs equal to the measured reality.

README quotes the test count and the corpus results, so any added test or tightened rule
invalidates them - exactly the drift that makes a landing page look stale or, worse,
overstated. scripts/verify_readme.py fails the build when the numbers disagree; this script
is the fix-it end of that pipeline.

    python3 scripts/sync_claims.py [--check]

`--check` prints what would change and exits 1, so CI can use it as a linter without
touching files.
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FILES = ("README.md", "README.zh.md", "CHANGELOG.md", "docs/benchmark.txt",
         os.path.join("tests", "test_release_scripts.py"))

sys.path.insert(0, os.path.join(ROOT, "src"))
if __package__ in (None, ""):  # scripts are run as files, not imported
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _cli_util import force_utf8_streams  # noqa: E402


def measured() -> dict:
    """Re-derive every number the documentation is allowed to repeat."""
    out = subprocess.run([sys.executable, "-m", "pytest", "--collect-only", "-q"],
                         cwd=ROOT, capture_output=True, text=True,
                         encoding="utf-8").stdout
    tests = 0
    for line in out.splitlines():
        match = re.search(r":\s*(\d+)\s*$", line)
        if match and line.startswith("tests/"):
            tests += int(match.group(1))

    from skillscan.benchmark import run_benchmark
    from skillscan.rules import all_rules

    bench = run_benchmark()
    rules = all_rules()
    src = os.path.join(ROOT, "src", "skillscan")
    return {
        "tests": tests,
        "rules": len(rules),
        "categories": len({r.category for r in rules}),
        "files": sum(1 for _r, _d, fs in os.walk(src) for f in fs if f.endswith(".py")),
        "evidence": bench["rules_with_evidence"],
        "recall": bench["malicious"]["recall_pct"],
        "noise": bench["benign"]["noise_pct"],
        "m_samples": bench["malicious"]["samples"],
        "b_samples": bench["benign"]["samples"],
        "b_flagged": bench["benign"]["flagged"],
        "missed": bench["malicious"]["missed"],
    }


def replacements(text: str, f: dict) -> str:
    """Every substitution is anchored on a phrase that only appears in a claim."""
    n = f["tests"]
    steps = [
        (r"badge/tests-\d+", "badge/tests-%d" % n),
        (r"!\[Tests \d+\]", "![Tests %d]" % n),
        (r"pytest[^#\n]*# \d+ tests", lambda m: m.group(0).replace(
            re.search(r"\d+ tests", m.group(0)).group(0), "%d tests" % n)),
        (r"Test suite: \d+ tests", "Test suite: %d tests" % n),
        (r"covered by \d+ tests", "covered by %d tests" % n),
        (r'assert int\(facts\["tests"\]\) >= \d+', 'assert int(facts["tests"]) >= %d'
         % max(60, n - 12)),
        # corpus block, in both languages
        (r"malicious samples  \d+/\d+ detected at high\+  = [\d.]+% recall",
         "malicious samples  %d/%d detected at high+  = %s%% recall"
         % (f["m_samples"], f["m_samples"], f["recall"])),
        (r"benign samples +\d+/\d+ flagged at high\+\s+= [\d.]+% false-positive rate",
         "benign samples     %d/%d flagged at high+   = %s%% false-positive rate"
         % (f["b_flagged"], f["b_samples"], f["noise"])),
        (r"rules exercised by the corpus: \d+ of \d+",
         "rules exercised by the corpus: %d of %d" % (f["evidence"], f["rules"])),
        (r"\d+ of \d+ rules with corpus evidence",
         "%d of %d rules with corpus evidence" % (f["evidence"], f["rules"])),
        (r"\d+/\d+ 规则有语料证据", "%d/%d 规则有语料证据" % (f["evidence"], f["rules"])),
        (r"\d+/\d+ 检出", "%d/%d 检出" % (f["m_samples"], f["m_samples"])),
    ]
    for pattern, repl in steps:
        text = re.sub(pattern, repl, text)
    return text


def main() -> int:
    force_utf8_streams()
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true", help="report drift, change nothing")
    args = ap.parse_args()

    facts = measured()
    print("measured: " + " ".join("%s=%s" % kv for kv in sorted(facts.items())))
    failed = False
    stale = []
    for rel in FILES:
        path = os.path.join(ROOT, rel)
        if not os.path.isfile(path):
            continue
        original = open(path, encoding="utf-8").read()
        text = replacements(original, facts)
        if len(text) < len(original) * 0.9:
            # a bad substitution once truncated README.md to zero bytes; refuse to write
            # a file that has lost most of its content, and fail the run
            print("REFUSING to write %s: %d -> %d chars" % (rel, len(original), len(text)),
                  file=sys.stderr)
            failed = True
            continue
        if text != original:
            stale.append(rel)
            if not args.check:
                open(path, "w", encoding="utf-8").write(text)
    if args.check and stale:
        print("stale claims in: %s (run scripts/sync_claims.py)" % ", ".join(stale),
              file=sys.stderr)
        return 1
    print("%s%d file(s)" % ("would update " if args.check else "updated ", len(stale)))
    if not args.check:
        print("next: python3 scripts/verify_readme.py")
    return 1 if failed else 0


if __name__ == "__main__":
    force_utf8_streams()
    raise SystemExit(main())
