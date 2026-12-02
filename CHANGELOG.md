# Changelog

All notable changes to ctxmeter are documented here. The format
follows Keep a Changelog; versioning is semantic.

## [1.0.0] - 2026-12-02

### Added

- Context Utility Bill: window utilization, per-type token attribution,
  top consumers, and a carried-load (token-turns) model that prices
  blocks the way APIs bill them - labelled as an upper-bound estimate.
- Three transcript adapters with auto-detection: generic event JSONL,
  Anthropic messages JSON (body, bare list, or JSONL of bodies), and
  chat-format JSONL; tolerant parsing with skip-and-count handling of
  malformed lines (or `--strict` rejection).
- Nine detectors: DUPLICATE_FETCH, SUPERSEDED_RESULT (tool_use/tool_result
  FIFO pairing), TOOL_RESULT_RETENTION, OVERSIZED_EVENT, NEAR_DUPLICATE
  (8-word shingle Jaccard), VERBATIM_REINJECTION, WHITESPACE_BLOAT,
  INSTRUCTION_LIKE_CONTENT, SECRET_IN_TRANSCRIPT - each citing events
  and a redacted evidence excerpt.
- Advisory, plan-only pruning plan (`ctxmeter/plan/1`): ordered,
  deduped, per-event-best recovery totals; never applied by the engine.
- Redaction engine across every output surface: GitHub/AWS/Google/
  Slack/OpenAI tokens, JWTs, bearer headers, private keys (full blocks
  and bare BEGIN lines), Luhn-gated credit cards, emails, and generic
  secret assignments.
- CLI: `audit` (--window, --price-in, --keep-tools, --oversized-pct,
  --out, --strict, --json, --stamp) and `selfcheck` (12 engine
  invariants including an offline source scan).
- 147 adversarial tests and a CI matrix on Python 3.10-3.13 with
  example-replay drift detection.

### Security

- Transcripts treated as untrusted data throughout; prompt-injection
  payloads flagged, never followed (behavioral tests).
- Plan-only writes: exactly report.md + plan.json into one directory;
  transcript byte-comparison tests.
- Resource caps: 256 MiB, 200k events, bounded scans.

### Known limitations

- Token counts are ceil(chars/4) estimates without provider counts.
- The billed-input model assumes no compaction occurred.
- Superseded detection falls back to tool-name keys when a transcript
  has no pairable tool_use events.
- `--price-out` is accepted but unused in v1.0.0.
