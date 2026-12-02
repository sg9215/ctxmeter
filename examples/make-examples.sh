#!/usr/bin/env bash
# Regenerate the committed example bill and plan from the synthetic
# fixture. CI replays this script and fails if the committed artifacts
# drift from engine output, so the examples can never lie about the
# engine's behavior.
set -euo pipefail
cd "$(dirname "$0")/.."

python3 ctxmeter.py audit \
  --transcript examples/fixtures/session.jsonl \
  --window 120000 \
  --price-in 3 \
  --stamp "example-2026-12-02" \
  --out examples/.regen

mv examples/.regen/report.md examples/bill-example.md
mv examples/.regen/plan.json examples/plan-example.json
rmdir examples/.regen
echo "examples regenerated: bill-example.md plan-example.json"
