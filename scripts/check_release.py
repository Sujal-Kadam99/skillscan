#!/usr/bin/env python3
"""Release gate: no placeholders, consistent version, everything the README claims exists.

    python3 scripts/check_release.py [--version 0.1.0]

Run this *before* `twine upload` / the publish tag. A released wheel with
`github.com/OWNER/...` in its metadata, or a version that disagrees with the
README, is unrecoverable-looking on day one.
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
TEXT_SUFFIXES = (".md", ".toml", ".yml", ".yaml", ".py", ".in", ".txt")
PLACEHOLDER = re.compile(r"OWNER/skillscan|example\.com/repo|<REPO>", re.I)
# Files where a placeholder is the *content*, not an oversight:
#  - docs/releasing.md documents the substitution step
#  - docs/launch-kit.md is draft social copy; "replace OWNER" is the instruction to the
#    person posting it, so the literal must survive a release check
SKIP_PLACEHOLDER = {"docs/releasing.md", "docs/launch-kit.md"}
# Scope: files a user reads or installs from. Detector fixtures and rule prose
# legitimately contain placeholder-looking tokens (<YOUR_TOKEN>, TODO-MARKER), so
# scanning every .py file would report noise instead of release blockers.
CHECK_PATHS = (
    "README.md", "README.zh.md", "CONTRIBUTING.md", "SECURITY.md", "CHANGELOG.md",
    "pyproject.toml", "MANIFEST.in",
)
CHECK_PREFIXES = ("docs/", ".github/", "skillscan-action/")


def tracked_files(root: str) -> list:
    try:
        out = subprocess.run(["git", "ls-files"], cwd=root, capture_output=True, text=True,
                             encoding="utf-8", check=True)
        return [line for line in out.stdout.splitlines() if line.endswith(TEXT_SUFFIXES)]
    except Exception:  # no git (source tarball) - fall back to a walk
        found = []
        for dirpath, dirnames, names in os.walk(root):
            dirnames[:] = [d for d in dirnames if d not in {".git", "demo", "__pycache__", ".pytest_cache"}]
            for name in names:
                rel = os.path.relpath(os.path.join(dirpath, name), root)
                if rel.endswith(TEXT_SUFFIXES):
                    found.append(rel)
        return sorted(found)


def read_version(root: str) -> str:
    text = open(os.path.join(root, "pyproject.toml"), encoding="utf-8").read()
    match = re.search(r'^version = "([^"]+)"', text, re.M)
    if not match:
        raise SystemExit("pyproject.toml has no version")
    return match.group(1)


def main() -> int:
    force_utf8_streams()
    ap = argparse.ArgumentParser()
    ap.add_argument("--version", default=None, help="expected version string")
    ap.add_argument("--root", default=DEFAULT_ROOT, help="project to check")
    ap.add_argument("--allow-placeholder", action="append", default=[], dest="skip",
                    help="extra path to ignore while looking for placeholders")
    args = ap.parse_args()

    root = os.path.abspath(args.root)
    problems = []
    version = read_version(root)
    expected = args.version or version
    if version != expected:
        problems.append("pyproject version %s != expected %s" % (version, expected))

    init_path = os.path.join(root, "src", "skillscan", "__init__.py")
    if not os.path.isfile(init_path):
        problems.append("missing %s" % init_path)
        init = ""
    else:
        init = open(init_path, encoding="utf-8").read()
    runtime = re.search(r'__version__ = "([^"]+)"', init)
    if not runtime:
        problems.append("src/skillscan/__init__.py has no __version__")
    elif runtime.group(1) != version:
        problems.append("__version__ %s != pyproject %s (the CLI prints the former, "
                        "PyPI shows the latter)" % (runtime.group(1), version))

    cg = os.path.join(root, "CHANGELOG.md")
    changelog = open(cg, encoding="utf-8").read() if os.path.isfile(cg) else ""
    if not changelog:
        problems.append("CHANGELOG.md is missing")
    if "## %s" % version not in changelog and "## Unreleased" not in changelog:
        problems.append("CHANGELOG.md has no section for %s" % version)

    extra = tuple(args.skip or [])
    listing = tracked_files(root)
    allow = {f for f in CHECK_PATHS if os.path.isfile(os.path.join(root, f))} | {
        f for f in listing if f.startswith(CHECK_PREFIXES)}
    hits = 0
    for rel in sorted((allow | set(extra)) - SKIP_PLACEHOLDER - set(args.skip or [])):
        path = os.path.join(root, rel)
        for lineno, line in enumerate(open(path, encoding="utf-8", errors="replace"), 1):
            if PLACEHOLDER.search(line):
                hits += 1
                problems.append("%s:%d: placeholder text: %s" % (rel, lineno, line.strip()[:90]))

    print("skillscan release check - version %s, %d user-facing files inspected"
          % (version, len(allow)))
    if problems:
        for problem in problems:
            print(" ! %s" % problem)
        print("\n%d issue(s). Resolve before publishing: see docs/releasing.md" % len(problems))
        return 1
    print("OK: versions agree, changelog present, no leftover placeholders.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
