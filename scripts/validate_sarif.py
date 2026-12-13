#!/usr/bin/env python3
"""Structural checks for a skillscan SARIF 2.1.0 document.

We emit SARIF so it can be ingested by code-scanning tools, so a malformed document is a real
defect even when the JSON parses. Checks are static: run the same rules a consumer applies so a
break shows up in CI instead of in someone's security dashboard.

    python3 scripts/validate_sarif.py skillscan-report.sarif --expect-results 20
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys

if __package__ in (None, ""):
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _cli_util import force_utf8_streams  # noqa: E402

LEVELS = {"none", "note", "warning", "error"}
_ABS_URI = re.compile(r"^(?:/|[A-Za-z]:[\\/]|\\\\)")


def looks_absolute(uri: str) -> bool:
    """True for a location that cannot be mapped onto a repository checkout.

    Deliberately not os.path.isabs(): SARIF artifact URIs are POSIX-style strings, and on
    Windows ntpath.isabs("/etc/passwd") is False, which made the check silently accept absolute
    URIs there (two CI tests on the Windows leg caught exactly that).
    """
    return bool(_ABS_URI.match(uri or "")) or "\\" in (uri or "")


def validate(doc, min_results=0, require_rules=True):
    errors = []
    if doc.get("version") != "2.1.0":
        errors.append("version must be 2.1.0, got %r" % doc.get("version"))
    runs = doc.get("runs")
    if not isinstance(runs, list) or not runs:
        return ["runs[] missing or empty"]
    for index, run in enumerate(runs):
        driver = ((run.get("tool") or {}).get("driver")) or {}
        if driver.get("name") != "skillscan":
            errors.append("run[%d] tool driver name is %r" % (index, driver.get("name")))
        if not driver.get("informationUri"):
            errors.append("run[%d] driver missing informationUri" % index)
        rules = driver.get("rules") or []
        if require_rules and not rules:
            errors.append("run[%d] driver has no rules[] (consumers cannot show help)" % index)
        ids = set()
        for rule in rules:
            if not rule.get("id"):
                errors.append("run[%d] a rule has no id" % index)
                continue
            if not (rule.get("shortDescription") or {}).get("text"):
                errors.append("rule %s missing shortDescription" % rule["id"])
            level = rule.get("defaultConfiguration", {}).get("level")
            if level not in LEVELS:
                errors.append("rule %s has invalid level %r" % (rule["id"], level))
            ids.add(rule["id"])
        for position, result in enumerate(run.get("results") or []):
            if result.get("ruleId") not in ids:
                errors.append("run[%d] result[%d] ruleId %r is not declared in rules[]"
                              % (index, position, result.get("ruleId")))
            if result.get("level") not in LEVELS:
                errors.append("run[%d] result[%d] invalid level %r"
                              % (index, position, result.get("level")))
            if not ((result.get("message") or {}).get("text")):
                errors.append("run[%d] result[%d] has no message.text" % (index, position))
            for loc in result.get("locations") or []:
                physical = (loc.get("physicalLocation") or {})
                art = (physical.get("artifactLocation") or {}).get("uri", "")
                if not art or looks_absolute(art):
                    errors.append("run[%d] result[%d] artifact uri %r must be relative"
                                  % (index, position, art))
                region = physical.get("region") or {}
                if region.get("startLine", 1) < 1:
                    errors.append("run[%d] result[%d] startLine must be >= 1" % (index, position))

    total = sum(len(r.get("results") or []) for r in runs)
    if total < min_results:
        errors.append("only %d result(s), expected at least %d" % (total, min_results))
    return errors


def main() -> int:
    force_utf8_streams()
    ap = argparse.ArgumentParser()
    ap.add_argument("path")
    ap.add_argument("--expect-results", type=int, default=0)
    args = ap.parse_args()
    with open(args.path, encoding="utf-8") as handle:
        doc = json.load(handle)
    errors = validate(doc, args.expect_results)
    total = sum(len(r.get("results") or []) for r in doc.get("runs", []))
    if errors:
        print("SARIF validation failed (%d issue(s)):" % len(errors), file=sys.stderr)
        for err in errors[:20]:
            print(" -", err, file=sys.stderr)
        return 1
    print("SARIF ok: %s, %d run(s), %d result(s)" % (args.path, len(doc["runs"]), total))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
