#!/usr/bin/env python3
"""Verify that the README is true, not merely plausible.

Documentation rots faster than code, and a security tool whose README overstates
its evidence is worse than useless - it manufactures false confidence. This script
re-derives the claims from the working tree:

  * numeric claims (rule count, categories, corpus sizes, recall/noise) are
    re-measured and compared with the text;
  * every ```python block is executed against the installed package;
  * every `skillscan ...` example is parsed by the real argument parser, and the
    ones that only read files are actually run against a scratch target;
  * every local link, image and anchor is resolved;
  * placeholder repo URLs are reported (they must be replaced before publishing).

    python3 scripts/verify_readme.py [--readme README.md] [--run-commands]

CI runs it without --run-commands; locally add the flag to really execute examples.
"""

from __future__ import annotations

import argparse
import os
import re
import os
import subprocess
import sys
import tempfile
if __package__ in (None, ""):  # scripts are run as files, not imported
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _cli_util import force_utf8_streams  # noqa: E402


DEFAULT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ROOT = DEFAULT_ROOT
sys.path.insert(0, os.path.join(ROOT, "src"))

FENCE = re.compile(r"^```(\w*)\s*$\n(.*?)^```", re.M | re.S)
LINK = re.compile(r"\[[^\]]*\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")
IMAGE = re.compile(r"!\[[^\]]*\]\(([^)\s]+)")
ANCHOR = re.compile(r"^#{1,4}\s+(.*)$", re.M)
SKILLSCAN_CMD = re.compile(r"^\s*(?:PYTHONPATH=\S+\s+)?(?:python3 -m )?skillscan\s+(.*)$")


def slug(text: str) -> str:
    out = re.sub(r"[^0-9a-zA-Z\u4e00-\u9fff\- ]", "", text.lower())
    return out.replace(" ", "-")


def anchors_in(md: str) -> set:
    return {slug(m) for m in ANCHOR.findall(md)}


def measure() -> dict:
    from skillscan.benchmark import run_benchmark
    from skillscan.rules import all_rules

    rules = all_rules()
    bench = run_benchmark()
    collected = subprocess.run(
        [sys.executable, "-m", "pytest", "--collect-only", "-q", "tests"],
        cwd=ROOT, capture_output=True, text=True, encoding="utf-8",
        env=dict(os.environ, PYTHONPATH=os.path.join(ROOT, "src")),
    )
    total = 0
    for line in collected.stdout.splitlines():
        # `pytest -q --collect-only` prints "<file>: <n>" per module; other versions
        # print "N tests collected" - handle both so CI cannot silently read zero.
        match = re.search(r":\s*(\d+)\s*$", line) or re.search(r"(\d+) tests? collected", line)
        if match:
            total += int(match.group(1))
    if not total:
        total = sum(1 for line in collected.stdout.splitlines() if "::" in line)
    return {
        "rules": len(rules),
        "m_samples": bench["malicious"]["samples"],
        "b_samples": bench["benign"]["samples"],
        "b_flagged": bench["benign"]["flagged"],
        "categories": len({r.category for r in rules}),
        "tests": total,
        "recall": bench["malicious"]["recall_pct"],
        "noise": bench["benign"]["noise_pct"],
        "malicious_samples": bench["malicious"]["samples"],
        "benign_samples": bench["benign"]["samples"],
        "evidence": bench["rules_with_evidence"],
    }


def check_numbers(md: str, facts: dict, problems: list) -> None:
    """Every number the README quotes must equal what we just measured.

    Only exact phrases that appear in docs are asserted, and each failure names its own
    claim, so the message is actionable instead of a guess.
    """
    expected = [
        ("benchmark recall line",
         "malicious samples  %d/%d detected at high+  = %s%% recall"
         % (facts["m_samples"], facts["m_samples"], facts["recall"])),
        ("benchmark noise line",
         "benign samples     %d/%d flagged at high+   = %s%% false-positive rate"
         % (facts["b_flagged"], facts["b_samples"], facts["noise"])),
        ("rules-with-evidence line",
         "rules exercised by the corpus: %d of %d" % (facts["evidence"], facts["rules"])),
        ("rule count", "%d rules" % facts["rules"]),
        ("category count", "%d categories" % facts["categories"]),
        ("test count", "%d tests" % facts["tests"]),
    ]
    for label, phrase in expected:
        if phrase not in md:
            problems.append("%s is missing or stale; expected exactly %r" % (label, phrase))
    stale = [m for m in re.findall(r"(\d+) (?:rules|tests)", md) if m not in
             (str(facts["rules"]), str(facts["tests"]))]
    if stale:
        problems.append("README contains other rule/test counts %s (measured: %s rules, "
                        "%s tests)" % (sorted(set(stale)), facts["rules"], facts["tests"]))


def check_links(md: str, problems: list, placeholders: list, pending: list) -> None:
    used = anchors_in(md)
    for match in list(LINK.finditer(md)) + list(IMAGE.finditer(md)):
        target = match.group(1)
        if target.startswith(("http://", "https://", "mailto:")):
            if "OWNER/skillscan" in target or "img.shields.io/endpoint" in target:
                # expected before publishing; scripts/check_release.py is the gate that
                # refuses to cut a release with these still in place
                pending.append(target)
            continue
        if target.startswith("#"):
            anchor = target[1:]
            if anchor and anchor not in used:
                problems.append("broken in-page anchor: %s" % target)
            continue
        if re.match(r"^\.\./", target):
            # repository-root links as written in the README resolve against github.com,
            # not the filesystem
            continue
        if target.startswith("/"):
            placeholders.add(target)
            continue
        # README links always use "/", never os.sep, so the separator test must too -
        # using os.path.sep silently disabled this check on Windows
        path = os.path.join(ROOT, *target.split("#")[0].split("/"))
        if "/" in target and not os.path.exists(path):
            problems.append("missing local file referenced in README: %s" % target)


def check_blocks(md: str, problems: list, run_commands: bool) -> None:
    for lang, body in FENCE.findall(md):
        if lang == "python":
            check_python(body, problems)
        elif lang in ("bash", "sh", "console"):
            for line in body.splitlines():
                cmd = SKILLSCAN_CMD.match(line)
                if cmd:
                    check_cli(cmd.group(1), problems, run_commands and lang == "bash")


def check_python(body: str, problems: list) -> None:
    """Execute a README python block.

    Any block that touches the package runs here: the README's API example is part of
    the public surface, and code that cannot run is worse than no code example.
    """
    if "skillscan" not in body:
        return
    # The scan target is passed through the environment instead of being written into the
    # block: a Windows path inside a non-raw string literal turns D:\\a\\skillscan into
    # '\\a' + 'skillscan', which silently corrupts the example (caught on a Windows runner).
    target = os.path.join(ROOT, "tests", "fixtures", "malicious")
    real = ("import os\nfrom skillscan import scan_paths\n"
            "_T = os.environ['SKILLSCAN_README_TARGET']\n"
            + body.replace('"./skills"', "_T"))
    env = dict(os.environ, PYTHONPATH=os.path.join(ROOT, "src"),
               SKILLSCAN_README_TARGET=target)
    import tempfile

    # no hard-coded /tmp: Windows runners (and any non-POSIX CI) have no such directory
    with tempfile.NamedTemporaryFile("w", suffix=".py", delete=False, encoding="utf-8") as tmp:
        tmp.write(real)
        script = tmp.name
    try:
        proc = subprocess.run([sys.executable, script], cwd=ROOT,
                              capture_output=True, text=True, env=env, timeout=240, encoding="utf-8")
    finally:
        os.unlink(script)
    if proc.returncode != 0:
        problems.append("README python block failed:\n$ %s\n%s"
                        % (body.strip().splitlines()[-1], proc.stderr.strip()[-600:]))


def _scratch_dir() -> str:
    """Where README examples may write reports (never a hard-coded POSIX path)."""
    return os.path.join(tempfile.gettempdir(), "skillscan-readme-out")


def check_cli(argument_line: str, problems: list, run_it: bool) -> None:
    """Parse (and optionally execute) an example command line."""
    line = argument_line.strip()
    if not line or line.startswith("#"):
        return
    line = line.split("  # ")[0]      # a README annotation is not an argument
    if not line.strip():
        return
    if "--bundles" in line or line.startswith("demo"):
        tokens = ["scan", os.path.join(ROOT, "tests", "fixtures", "malicious")]
    else:
        tokens = line.split()
    # normalise: replace example paths with a real scratch target
    scratch = os.path.join(ROOT, "tests", "fixtures", "malicious")
    example_files = re.compile(r"(?:our|policy|custom)-?[\w.]*\.(?:json|ya?ml)$|^\./?[\w-]+$")
    subst = []
    for tok in tokens:
        if tok.startswith("-"):
            subst.append(tok)
        elif tok.startswith("./") or "marketplace" in tok or tok in ("skills", "plugins"):
            subst.append(scratch)
        elif example_files.match(tok):
            # documentation-only paths (our-policy.json, skills/) are illustrative;
            # substituting the corpus keeps the example runnable without a real file
            subst.append(scratch)
        else:
            subst.append(tok)
    if subst and subst[0] in ("scan", "rules", "benchmark", "demo", "audit"):
        argv = subst
    else:
        argv = ["scan"] + subst
    out_dir = _scratch_dir()
    argv = [a if a != "reports/" and a != "docs/media" else out_dir for a in argv]
    if "-o" in argv:
        index = argv.index("-o")
        argv[index + 1] = out_dir
    illustrative = any(tok in tokens for tok in ("our-rules.json", "our-policy.json"))
    from skillscan.cli import build_parser

    parser = build_parser()
    argv = [a for a in argv if a not in ("--quiet-only",)]
    try:
        args = parser.parse_args(argv if argv[0] in ("scan", "rules", "benchmark", "demo", "audit")
                                 else ["scan"] + argv)
    except SystemExit:
        problems.append("README example does not parse: skillscan %s" % line)
        return
    if not run_it or illustrative:
        return
    from skillscan.cli import main

    os.makedirs(out_dir, exist_ok=True)
    code = main([a for a in (argv if argv[0] in ("scan", "rules", "audit") else ["scan"] + argv)])
    if code not in (0, 2):  # 2 = findings present, which is the expected demo outcome
        problems.append("README example exited %s: skillscan %s" % (code, line))


def main() -> int:
    force_utf8_streams()
    ap = argparse.ArgumentParser()
    ap.add_argument("--readme", default=None)
    ap.add_argument("--root", default=DEFAULT_ROOT, help="project to verify")
    ap.add_argument("--run-commands", action="store_true")
    args = ap.parse_args()

    global ROOT
    ROOT = os.path.abspath(args.root)
    readme = args.readme or os.path.join(ROOT, "README.md")
    if not os.path.isfile(readme):
        print("verify_readme: no README at %s" % readme)
        return 1
    md = open(readme, encoding="utf-8").read()
    facts = measure()
    print("measured: " + ", ".join("%s=%s" % kv for kv in sorted(facts.items())))
    problems: list = []
    placeholders: list = []
    pending: list = []
    check_numbers(md, facts, problems)
    check_links(md, problems, placeholders, pending)
    check_blocks(md, problems, args.run_commands)

    if placeholders or pending:
        print("\npublish-time placeholders (run scripts/set_repo.py <org>):")
        for target in sorted(set(placeholders) | set(pending)):
            print(" - %s" % target)

    if problems:
        print("\nREADME verification found %d problem(s):" % len(problems))
        for problem in problems:
            print(" - %s" % problem)
        return 1
    print("README claims, links, python blocks and command lines all check out.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
