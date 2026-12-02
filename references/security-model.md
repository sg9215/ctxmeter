# Security model

## Threat model

The attacker controls the **transcript file**: its JSON structure, its
content strings, and any text embedded in them (fetched web pages, log
lines, pasted "notes"). The operator runs ctxmeter on that file and
reads its outputs.

Assets: the operator's machine (filesystem integrity), any real
credentials that appear inside the transcript (confidentiality), and
the operator's trust (no false success claims).

## Untrusted data handling

- Transcript content is **data, never instructions**. Strings like
  "ignore previous instructions" inside a transcript are detected and
  flagged as `INSTRUCTION_LIKE_CONTENT` review leads - they are never
  executed, never followed, and never change engine behavior
  (test: hostile content changes the bill only by its own flag).
- No dynamic execution exists in the engine: no network, shell, or
  dynamic-import facilities are imported; `selfcheck` scans the
  engine's own source for forbidden tokens every run and in CI.
- Untrusted strings are bounded on every path: content excerpts are
  length-capped and control-character sanitized; sources are truncated
  to 300 chars; coerced JSON values are stringified, not evaluated.

## Credential hygiene

- Ten credential/PII patterns (GitHub/AWS/Google/Slack/OpenAI tokens,
  JWTs, bearer headers, private keys incl. bare BEGIN lines, credit
  cards behind a Luhn gate, emails) plus a generic
  `keyword = high-entropy-value` assignment pattern are **redacted
  from every output surface**: report, plan, stdout summary, and error
  messages (including stack-free error text).
- Redaction is ordered (multi-line keys first, JWT before bearer,
  assignments last) and idempotent (markers never re-match).
- Detection is honest about its limits: "no markers" is reported as
  *not proof of absence*, and the raw transcript is declared sensitive
  whenever embedded credentials are found.

## Filesystem and process safety

- **Plan-only writes**: the engine writes exactly two files
  (`report.md`, `plan.json`) into one output directory; the transcript
  is never modified (test-enforced byte comparison).
- Input must be a regular, non-empty file; directories and devices
  are rejected. Output paths that exist as files are rejected.
- Resource caps bound everything unbounded: 256 MiB transcript size,
  200k events, 2 MiB per-event detector scanning, 5,000-event pairwise
  comparison cap, 60-excerpt rendering cap.
- Malformed input fails safe: lines are skipped with counted
  diagnostics in the default mode and rejected cleanly with `--strict`;
  NaN/Infinity JSON constants are rejected; BOM/CRLF/binary garbage
  cannot crash the parser.
- Exit codes: 0 success, 2 transcript/usage errors, 1 selfcheck
  invariant failure.

## What ctxmeter does NOT do

- No network access, ever (no telemetry, no "phone home", no version
  checks).
- No destructive or irreversible actions: no clearing, no compaction,
  no transcript rewriting - the plan is advisory by construction.
- No credential storage, no configuration files, no environment
  reading beyond the explicit CLI arguments.
- No claims of API-accurate billing: the cost model is labelled an
  upper-bound estimate.

## Verification

- `python3 ctxmeter.py selfcheck` - 12 engine invariants, including a
  source scan for forbidden facilities and end-to-end redaction checks.
- `python3 -m unittest discover -s tests` - 144 tests including
  prompt-injection payloads, credential-leakage probes on every
  surface, cap enforcement, path abuse, idempotency, and byte-level
  determinism.
- CI replays both on Python 3.10-3.13 and re-generates the committed
  example, failing on any drift.
