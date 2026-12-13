
#!/usr/bin/env python3
import os
import subprocess

CHANGED = subprocess.run(["git", "diff", "--name-only", "HEAD~1"],
                         capture_output=True, text=True).stdout.split()


def modules(paths):
    out = set()
    for path in paths:
        base = os.path.basename(path)
        if base.endswith(".py") and not base.startswith("test_"):
            out.add(base[:-3])
    return sorted(out)


if __name__ == "__main__":
    print(" ".join("tests/test_%s.py" % m for m in modules(CHANGED)))
