# Contributing

ctxmeter is deliberately a single-file, zero-dependency engine. Keep
it that way.

## Ground rules

1. **Offline forever.** No network, shell, or dynamic-execution
   facilities - `selfcheck`'s source scan must stay green (and the
   scan's token list is built by concatenation so the engine's own
   source never trips it).
2. **Plan-only.** The engine never edits transcripts and never applies
   its own pruning plan.
3. **Redact every output surface.** If you add an output path, run it
   through the Redactor and add a leakage test.
4. **Honest units.** Every number is counted, estimated, or modeled -
   label which, and document the formula in
   `references/metering-model.md`.

## Workflow

```bash
# after every engine change, all three must pass:
python3 -m unittest discover -s tests -v   # 147 tests
python3 ctxmeter.py selfcheck              # 12 invariants, ALL OK
bash examples/make-examples.sh && git diff --exit-code -- examples/
```

The example replay is part of the definition of done: regenerate the
fixture only via `examples/fixtures/make_session.py`, commit both the
fixture and the regenerated bill/plan together, and never edit
`bill-example.md` by hand.

## Tests

- Every bug fix gets a regression test.
- New detectors need a positive AND a negative case in
  `tests/test_detectors.py`.
- New redaction patterns need corpus samples plus benign controls
  that must NOT be redacted (false positives are bugs too).

## Commits

Conventional commits (`feat:`, `fix:`, `test:`, `docs:` ...), one
logical change per commit. Small, reviewable diffs beat heroic ones.
