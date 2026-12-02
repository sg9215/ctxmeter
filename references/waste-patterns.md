# Waste patterns: signatures, thresholds, tradeoffs

Every detector is a deterministic heuristic over the normalized event
stream. Findings cite event ids and a redacted excerpt so a human can
overrule them. Severity is a sorting hint, not a verdict.

## DUPLICATE_FETCH - medium, deduplicate

**Signature:** two or more `tool_use` events share a fetch key
(tool name + first 120 chars of normalized arguments).
**Savings:** total size - newest fetch size.
**False positives:** deliberate refreshes (a re-grep after a change).
The risk note asks the human to confirm.

## SUPERSEDED_RESULT - medium, clear

**Signature:** within one fetch-key group of `tool_result` events,
everything except the newest result is superseded while still live.
Results are paired with their `tool_use` FIFO when the transcript
supports pairing; otherwise the tool name alone groups them (coarser -
documented limitation).
**Savings:** the superseded result's size. The description also shows
the carried token-turns the block burned.

## TOOL_RESULT_RETENTION - low, clear

**Signature:** any `tool_result` older than the last `--keep-tools`
results (default 3). This is the offline mirror of tool-result
clearing: for re-callable tools, dropping old verbatim output is the
cheapest lossless reclaim.
**Savings:** the stale result's size.
**Tuning:** `--keep-tools 0` flags every result; raise it for
sessions that quote old outputs verbatim.

## OVERSIZED_EVENT - medium/high, compact

**Signature:** a single event at or above `--oversized-pct` percent of
the effective window (default 5%; severity escalates to high at 2x the
threshold).
**Savings:** size - threshold.
**Tradeoff:** the compact-vs-clear call depends on whether the content
is re-fetchable; the action says "compact" and the risk note reminds
the executor to prefer summaries over verbatim carriage.

## NEAR_DUPLICATE - medium, deduplicate

**Signature:** Jaccard similarity of 8-word shingle sets between two
content events of at least 400 chars is >= 0.80, compared over at most
5,000 candidate events.
**Savings:** the smaller of the pair.
**Why 8 words / 0.80:** short shingles match boilerplate everywhere;
long ones miss light edits. 8/0.80 catches re-derivations and
re-formatted dumps while ignoring ordinary conversational overlap.
The cap bounds the O(n^2) comparison; larger sessions compare their
5,000 largest events first.

## VERBATIM_REINJECTION - low, deduplicate

**Signature:** a blank-line-delimited paragraph of at least 120 chars,
byte-identical (after whitespace normalization) across two or more
events. Capped at 60 rendered findings.
**Savings:** paragraph size * (copies - 1).

## WHITESPACE_BLOAT - low, compact

**Signature:** an event with >= 500 estimated tokens where more than
60% of its lines are blank.
**Savings:** size * blank-line fraction.

## INSTRUCTION_LIKE_CONTENT - info, review

**Signature:** untrusted content (anything except system events)
contains a marker string such as "ignore previous instructions",
"disregard previous", "system prompt:", "exfiltrate", "delete all
files", "rm -rf".
**Behavior:** flagged for human review. Never acted on, never removed.
System prompts legitimately contain instruction-like language and are
exempt.

## SECRET_IN_TRANSCRIPT - info, review

**Signature:** the redaction engine detects a credential or PII
pattern inside transcript content (isolated probe per event, first
100k chars).
**Behavior:** the finding names the pattern kinds and counts, shows a
redacted excerpt, and tells the human the raw transcript file is
sensitive and real credentials should be rotated.

## Threshold defaults at a glance

| Knob | Default | CLI |
|---|---|---|
| keep last N tool results | 3 | `--keep-tools` |
| oversized event | 5% of window | `--oversized-pct` |
| near-dup similarity | 0.80 | - |
| near-dup min size | 400 chars | - |
| verbatim min paragraph | 120 chars | - |
| whitespace min size | 500 tokens | - |
| blank-line fraction | > 60% | - |
