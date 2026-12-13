#!/usr/bin/env python3
"""Write shields.io *endpoint* badge JSON from the measured benchmark numbers.

    python3 scripts/badge.py            # docs/badge-recall.json + docs/badge-noise.json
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

COLOR = {"pass": "brightgreen", "warn": "orange", "fail": "red"}


def badge(label: str, message: str, status: str) -> dict:
    return {"schemaVersion": 1, "label": label, "message": message, "color": COLOR[status]}


def main() -> int:
    force_utf8_streams()
    out = run_benchmark()
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    docs = os.path.join(here, "docs")
    os.makedirs(docs, exist_ok=True)

    recall = out["malicious"]["recall_pct"]
    noise = out["benign"]["noise_pct"]
    files = {
        "badge-recall.json": badge("detection", "%s%% on %d samples" % (recall, out["malicious"]["samples"]),
                                   "pass" if recall >= 95 else ("warn" if recall >= 85 else "fail")),
        "badge-noise.json": badge("false positives", "%s%% on %d clean samples" % (noise, out["benign"]["samples"]),
                                  "pass" if noise <= 5 else ("warn" if noise <= 15 else "fail")),
    }
    for name, payload in files.items():
        with open(os.path.join(docs, name), "w", encoding="utf-8") as handle:
            json.dump(payload, handle, indent=2)
            handle.write("\n")
        print("%-20s %s" % (name, payload["message"]))
    print("rules exercised: %s/%s" % (out["rules_with_evidence"], out["rules_total"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
