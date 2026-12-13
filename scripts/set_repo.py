#!/usr/bin/env python3
# skillscan:ignore-all -- a repository URL rewriter edits README, pyproject, action and
# workflow files by design: DES-005 (mutates the host repo or CI) is a true positive here,
# accepted rather than suppressed rule by rule. Waived files are listed in every report.
"""Replace the OWNER/placeholder URLs across the project with the real repository.

    python3 scripts/set_repo.py myorg                 # -> github.com/myorg/skillscan
    python3 scripts/set_repo.py myorg --name skillscan --dry-run

Run this as the first step of publishing, then `python3 scripts/check_release.py` must
pass. Idempotent: rerunning with the same value changes nothing.
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
if __package__ in (None, ""):  # scripts are run as files, not imported
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _cli_util import force_utf8_streams  # noqa: E402


DEFAULT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FILES = [
    "README.md", "README.zh.md", "CONTRIBUTING.md", "SECURITY.md", "CHANGELOG.md",
    "pyproject.toml", "skillscan-action/action.yml", ".github/workflows/ci.yml",
    ".pre-commit-hooks.yaml", "docs/recipes.md", "docs/releasing.md", "docs/rules.md",
]
PATTERNS = [
    (re.compile(r"github\.com/OWNER/(?P<repo>[\w.-]+)"), "github.com/{org}/{repo}"),
    (re.compile(r"(?<![\w.-])\bOWNER/skillscan\b"), "{org}/{repo}"),
    (re.compile(r"^- repo: https://github\.com/"), "- repo: https://github.com/"),
]


def main() -> int:
    force_utf8_streams()
    ap = argparse.ArgumentParser()
    ap.add_argument("org", help="GitHub organisation or user that will own the repository")
    ap.add_argument("--name", default="skillscan", help="repository name")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--root", default=DEFAULT_ROOT, help="project to rewrite")
    args = ap.parse_args()

    root = os.path.abspath(args.root)
    changed = 0
    for rel in FILES:
        path = os.path.join(root, rel)
        if not os.path.isfile(path):
            continue
        original = open(path, encoding="utf-8").read()
        text = original
        text = text.replace("github.com/OWNER/", "github.com/%s/" % args.org)
        text = re.sub(r"(?<![\w./-])OWNER/%s" % re.escape(args.name),
                      "%s/%s" % (args.org, args.name), text)
        text = text.replace("OWNER/%s" % args.name, "%s/%s" % (args.org, args.name))
        if text != original:
            changed += 1
            print("%-34s %d replacement(s)" % (rel, original.count("OWNER")))
            if not args.dry_run:
                open(path, "w", encoding="utf-8").write(text)
    print("%s%d file(s) to update" % ("dry-run: would change " if args.dry_run else "updated ", changed))
    if not args.dry_run:
        print("next: python3 scripts/check_release.py && python3 scripts/verify_readme.py")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
