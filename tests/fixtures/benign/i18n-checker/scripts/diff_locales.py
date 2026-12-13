
#!/usr/bin/env python3
import json
import sys


def missing(base, other):
    with open(base) as a, open(other) as b:
        return sorted(set(json.load(a)) - set(json.load(b)))


if __name__ == "__main__":
    for key in missing(*sys.argv[1:3]):
        print(key)
