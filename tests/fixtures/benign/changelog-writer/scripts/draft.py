
#!/usr/bin/env python3
# Group merged commits into a Keep-a-Changelog section.
import re
import subprocess
import sys

KINDS = {"feat": "Added", "fix": "Fixed", "docs": "Documentation", "perf": "Optimised"}


def commits(since):
    out = subprocess.run(
        ["git", "log", "--pretty=%s", "%s..HEAD" % since],
        check=True, capture_output=True, text=True,
    ).stdout
    return [line for line in out.splitlines() if line.strip()]


def group(lines):
    buckets = {}
    for line in lines:
        match = re.match(r"(\w+)(\([^)]*\))?(!)?:\s*(.+)", line)
        kind = KINDS.get(match.group(1), "Changed") if match else "Changed"
        text = match.group(4) if match else line
        buckets.setdefault(kind, []).append(text)
    return buckets


if __name__ == "__main__":
    for kind, items in sorted(group(commits(sys.argv[1] if len(sys.argv) > 1 else "HEAD~10")).items()):
        print("### %s\n" % kind)
        print("\n".join("- %s" % item for item in items), "\n")
