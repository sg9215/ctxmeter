# Security Policy

## Supported versions

| Version | Supported |
|---|---|
| 1.0.x | yes |

## Reporting a vulnerability

Open a GitHub security advisory (Reporting tab) or a private issue.
Please include the transcript or input that triggers the behavior if
you can share it. Do not open public issues for suspected
vulnerabilities.

## Threat model

The attacker controls a transcript file: its JSON structure and every
string inside it. The operator runs ctxmeter on that file and reads
its outputs. Assets: the operator's filesystem, real credentials that
appear inside the transcript, and honest reporting.

Full model: `references/security-model.md`.

## Mitigations

- Transcripts are untrusted **data**: never executed, never followed;
  instruction-like content is flagged for human review only.
- Engine is offline by construction; `selfcheck` scans its own source
  for network/shell/dynamic-execution tokens (kept in CI).
- Secrets and PII detected in transcript content are redacted from
  every output surface, including error messages.
- Plan-only: the engine writes exactly `report.md` + `plan.json` to
  one directory and never modifies the input; clearing/compaction is
  executed only by the operator after explicit review.
- Resource caps: 256 MiB input, 200k events, bounded pairwise scans;
  malformed lines are skipped-and-counted or rejected with `--strict`,
  never crash-looped.

## Non-goals / residual risks

- Redaction is regex-based and best-effort: a novel credential format
  can pass through. The bill says absence of markers is not proof of
  absence.
- The `SECRET_IN_TRANSCRIPT` flag describes the transcript file, not
  the engine's outputs: the raw file still contains whatever it
  contained.
- Heuristic findings (waste patterns) can be wrong; each cites
  evidence precisely so a human can overrule it.
- `--price-out` is accepted but unused in v1.0.0.

## Verification

- `python3 ctxmeter.py selfcheck` (12 invariants)
- `python3 -m unittest discover -s tests` (144 tests)
- CI matrix Python 3.10-3.13, plus example replay diff.
