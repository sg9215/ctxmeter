# ctxmeter

The utility meter for AI agent context windows. Save a session
transcript, and ctxmeter renders an evidence-cited **Context Utility
Bill**: where every token of attention went, what is waste, what it
cost, and a **plan-only** pruning plan. Fully offline, zero
dependencies, one file.

```
Context bill written to ctxmeter-report/report.md
  events: 27  session tokens: 7,491  (6.2% of 120,000 window)
  findings: 13 (DUPLICATE_FETCHx1, NEAR_DUPLICATEx1, OVERSIZED_EVENTx1, ...)
  plan-only pruning: est. 6,701 tokens recoverable (see plan.json - advisory, never auto-applied)
```

## The problem

Agent sessions quietly fill up with dead context: the same file read
three times, a 2,000-line log dump carried verbatim to the end of the
conversation, an old tool result superseded but still live, the same
summary re-derived twice. Every provider bills that dead weight again
on every subsequent turn, and it degrades reasoning long before the
hard limit. Runtime primitives exist - Anthropic context editing,
tool-result clearing, Deep Agents truncation - but nothing tells you
**what to clear and what it would save**, measured from your own saved
sessions, before you commit to it.

ctxmeter is that missing instrument: a deterministic, offline auditor
that meters where the budget went and proves every claim with cited
evidence from the transcript.

## What it does

- **Meters token attribution** - per content type, per event, per
  source, against a real or assumed window.
- **Computes carried load** - the token-turns each block burned while
  it stayed live, which is how APIs actually bill; a stale block costs
  its size times its turns alive.
- **Detects nine waste patterns** - duplicate fetches, superseded
  results, oversized events, near-duplicates (8-word shingle
  similarity), verbatim re-injection, tool-result retention, whitespace
  bloat - each with a redacted evidence excerpt and savings estimate.
- **Flags untrusted content** - instruction-like strings (prompt
  injection attempts) and embedded credentials are surfaced as human
  review leads; ctxmeter never follows them and never prints detected
  secrets.
- **Redacts everywhere** - ten credential/PII patterns plus a generic
  assignment pattern are masked in every output surface, including
  error messages.
- **Plans, never acts** - `plan.json` is an ordered, deduped advisory;
  the engine never edits transcripts.

## What makes it different

- **Offline and deterministic** - pure Python stdlib, no network, no
  API keys, byte-identical outputs across runs (CI-enforced against
  the committed example).
- **Harness-agnostic** - parses generic event JSONL, Anthropic messages
  JSON, and chat-format JSONL with auto-detection, instead of locking
  you into one vendor's telemetry.
- **Carried-load economics** - prices waste the way APIs do (per
  re-sent block), not just by content size; every formula is
  documented with a worked example.
- **Evidence-cited findings** - no black-box scoring: every finding
  names its events and shows a redacted excerpt so a human can
  overrule it.
- **Security-first by construction** - plan-only writes, untrusted
  transcript handling, secret redaction, and resource caps are engine
  invariants checked by `selfcheck` and the test suite.

## How it works

```
transcript ──▶ adapters (generic / anthropic / chat)
          ──▶ Meter        (tokens, turns, carried load)
          ──▶ 9 detectors  (waste + untrusted-content flags)
          ──▶ redaction    (every output surface)
          ──▶ report.md    (the bill)
          ──▶ plan.json    (advisory, plan-only)
```

See `references/metering-model.md` for the formulas,
`references/waste-patterns.md` for signatures and thresholds,
`references/transcript-formats.md` for input schemas, and
`references/security-model.md` for the threat model.

## Installation

```bash
# as a Claude / agent skill
cp -r ctxmeter ~/.claude/skills/   # or your agent's skills directory

# or standalone - there is nothing to install
python3 ctxmeter.py --help
```

Requires Python 3.10+. No dependencies, no configuration, no network.

## Usage

```bash
# meter a saved session
python3 ctxmeter.py audit --transcript session.jsonl

# with a real window and price (per 1M input tokens)
python3 ctxmeter.py audit --transcript session.jsonl \
    --window 200000 --price-in 3 --out ctxmeter-report

# machine-readable summary for scripts / CI
python3 ctxmeter.py audit --transcript session.jsonl --json

# reject malformed lines instead of skipping them
python3 ctxmeter.py audit --transcript session.jsonl --strict

# tune retention and oversized thresholds
python3 ctxmeter.py audit --transcript session.jsonl \
    --keep-tools 2 --oversized-pct 3

# engine invariants (offline, used by CI)
python3 ctxmeter.py selfcheck
```

A full worked example - a synthetic incident-investigation session with
every waste pattern planted - lives in `examples/`, regenerated and
diff-checked by CI so it can never drift from engine behavior.

## Configuration

| Option | Default | Meaning |
|---|---|---|
| `--window N` | assumed 200,000 | context window in tokens for utilization math |
| `--price-in X` | none | input price per 1M tokens for the cost line (never invented) |
| `--currency C` | `$` | cost-line currency symbol |
| `--keep-tools N` | 3 | last N tool results kept live when finding clearable blocks |
| `--oversized-pct P` | 5 | flag single events over P% of the window |
| `--out DIR` | `ctxmeter-report` | where `report.md` / `plan.json` are written |
| `--strict` | off | fail on malformed transcript lines instead of skipping |
| `--stamp LABEL` | none | reproducibility label; no wall-clock time is embedded |

## Security model

- Transcripts are **untrusted data**: never executed, never followed;
  instruction-like content is flagged for humans, never obeyed.
- **Offline forever**: no network imports exist in the engine;
  `selfcheck` scans its own source to keep it that way.
- **Secrets redacted** from every output (report, plan, stdout,
  errors): GitHub/AWS/Google/Slack/OpenAI tokens, JWTs, bearer
  headers, private keys, credit cards (Luhn-gated), emails, and
  generic secret assignments.
- **Plan-only**: writes exactly two files into one output directory;
  the input transcript is never modified (test-enforced).
- **Resource caps**: 256 MiB, 200k events, bounded pairwise scans,
  malformed-line skipping with counted diagnostics.
- **No secrets in the repo**: the example fixture uses clearly
  synthetic placeholders.

Report vulnerabilities per `SECURITY.md`.

## Testing

```bash
python3 -m unittest discover -s tests -v   # 147 tests
python3 ctxmeter.py selfcheck              # 12 engine invariants
bash examples/make-examples.sh && git diff --exit-code -- examples/
```

The suite covers the full adversarial surface: malformed and hostile
inputs, NaN/BOM/binary files, prompt-injection payloads, credential
leakage across all surfaces, path and cap abuse, idempotency, and
byte-level determinism. CI runs the matrix on Python 3.10-3.13.

## Known limitations

- Token counts are `ceil(chars/4)` estimates unless the transcript
  supplies real counts; providers tokenize differently.
- The billed-input model assumes no compaction occurred - it is an
  upper bound, not an API invoice.
- Waste patterns are heuristics; each finding cites evidence precisely
  so a human can overrule it.
- Generic transcripts without tool_use/tool_result pairing may
  conflate same-named tool calls (superseded detection falls back to
  tool-name keys).
- `--price-out` is accepted but unused in v1.0.0 (the bill is an
  input-model document).

## License

MIT - see `LICENSE`.

## Contributing

See `CONTRIBUTING.md`. Every change that touches the engine must keep
`selfcheck` at ALL OK, the suite green, and the committed example
byte-identical (`bash examples/make-examples.sh && git diff`).
