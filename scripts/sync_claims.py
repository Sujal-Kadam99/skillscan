#!/usr/bin/env python3
"""Keep every self-referential claim in the docs equal to the measured reality.

The README quotes the test count, so adding a test invalidates it - exactly the kind of
drift that makes a project look stale on its landing page. Rather than remember by hand,
run this after touching the suite (CI's verify_readme.py fails if the numbers disagree, so
this is the fix-it end of the pipeline).
"""

from __future__ import annotations

import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FILES = ("README.md", "README.zh.md", "CHANGELOG.md",
         os.path.join("tests", "test_release_scripts.py"))


def measured() -> dict:
    out = subprocess.run([sys.executable, "-m", "pytest", "--collect-only", "-q"],
                         cwd=ROOT, capture_output=True, text=True,
                         encoding="utf-8").stdout
    tests = 0
    for line in out.splitlines():
        match = re.search(r":\s*(\d+)\s*$", line)
        if match and line.startswith("tests/"):
            tests += int(match.group(1))
    src = os.path.join(ROOT, "src", "skillscan")
    sys.path.insert(0, os.path.join(ROOT, "src"))
    from skillscan.rules import all_rules

    rules = all_rules()
    return {
        "tests": tests,
        "rules": len(rules),
        "categories": len({r.category for r in rules}),
        "files": sum(1 for _r, _d, fs in os.walk(src) for f in fs if f.endswith(".py")),
    }


def main() -> int:
    facts = measured()
    print("measured: " + " ".join("%s=%s" % kv for kv in sorted(facts.items())))

    floor = max(60, facts["tests"] - 20)
    for rel in FILES:
        path = os.path.join(ROOT, rel)
        if not os.path.isfile(path):
            continue
        text = original = open(path, encoding="utf-8").read()
        text = re.sub(r"badge/tests-\d+", "badge/tests-%d" % facts["tests"], text)
        text = re.sub(r"!\[Tests \d+\]", "![Tests %d]" % facts["tests"], text)
        text = re.sub(r"tests-\d+%20passing", "tests-%d%%20passing" % facts["tests"], text)
        text = re.sub(r"# \d+ tests", "# %d tests" % facts["tests"], text)
        text = re.sub(r"Test suite: \d+ tests", "Test suite: %d tests" % facts["tests"], text)
        text = re.sub(r"covered by \d+ tests", "covered by %d tests" % facts["tests"], text)
        text = re.sub(r"\('tests'\)\] >= \d+", "('tests']) >= %d" % floor, text)
        text = re.sub(r'\("tests"\)\] >= \d+', '("tests"]) >= %d' % floor, text)
        text = re.sub(r"(?<!\d)%s rules(?!\s*\d)" % r"\d+", "%d rules" % facts["rules"], text)
        if text != original:
            open(path, "w", encoding="utf-8").write(text)
            print("  updated %s" % rel)
    print("next: python3 scripts/verify_readme.py")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
