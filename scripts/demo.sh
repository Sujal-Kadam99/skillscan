#!/usr/bin/env bash
# skillscan:ignore-all  (this script quotes scanner commands and rm -rf for cleanup)
# Regenerate everything the README shows. Run from the repository root.
set -euo pipefail
cd "$(dirname "$0")/.."
export PYTHONPATH="${PYTHONPATH:-src}"

echo "==> rule catalog"
python3 -m skillscan rules --format markdown > docs/rules.md

echo "==> labelled corpus"
python3 -m skillscan benchmark | tee docs/benchmark.txt

# known false positive: this line mentions skillscan next to "--false-safe",
# which is the shape OVR-005 looks for. Documented in the README.
echo "==> 260-bundle demo corpus + reports"  # skillscan:ignore OVR-005
rm -rf demo/skillscan-report.*
python3 -m skillscan demo --bundles 240 --false-safe 20 -o demo \
| sed -n "3,18p" > docs/demo-table.md  # keep the summary table only

echo "==> terminal screenshot material"
python3 -m skillscan demo --bundles 6 --no-report --seed 11 | head -22 > docs/demo.txt || true  # skillscan:ignore OVR-005

echo "done: demo/skillscan-report.{html,json,md}, docs/rules.md, docs/benchmark.txt"
