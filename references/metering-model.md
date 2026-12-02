# The metering model

Every number in a ctxmeter bill is one of: a **counted** input (events,
lines), an **estimated** quantity (tokens), or a **modeled** quantity
(carried load, cost). The bill labels which is which; this document
defines them exactly.

## 1. Token estimation

```
tokens(event) = given_count            if the transcript supplies a sane one
              = ceil(chars / 4)        otherwise
```

- "Sane" means an integer in `[0, 10^9]`. Negative, boolean, NaN,
  infinite, or absurd values fall back to the estimate.
- `ceil(chars/4)` is a documented approximation, not a tokenizer.
  Providers count differently (roughly 3.5-5 chars/token for English,
  more for CJK). When exact numbers matter, export a transcript format
  that carries provider counts in the `tokens` field.
- Empty content counts as 0 tokens but still exists as an event.

## 2. Turns

```
turn(event)   = number of user events at or before it (0 before the
                first user event)
total_turns   = max(user events, 1)
```

A turn is delimited by user messages, because that is when the
provider bills input again. A session with no user events (pure tool
chatter) is a single turn.

## 3. Carried load (the attention tax)

A block that enters the window is re-sent as input on every subsequent
turn while it stays live. So the input cost of a block is not its size
but its size times how long it survived:

```
turns_alive(e) = total_turns - max(turn(e), 1) + 1
carried(e)     = tokens(e) * turns_alive(e)
billed_input   = sum(carried(e) for e in events)
```

`max(turn(e), 1)`: blocks before the first user event (system prompts)
are billed from turn 1 onward, not from a phantom "turn 0".

**Worked example.** Window with system prompt (10 tokens, before the
first user event), one user turn, then an assistant block of 20 tokens,
then a second user turn and a final assistant block of 10 tokens:

| Event | tokens | turn | turns_alive | carried |
|---|---:|---:|---:|---:|
| system | 10 | 0 | 2 | 20 |
| user   | 10 | 1 | 2 | 20 |
| assistant (20 tok) | 20 | 1 | 2 | 40 |
| user   | 10 | 2 | 1 | 10 |
| assistant (10 tok) | 10 | 2 | 1 | 10 |
| **total** | **60** | | | **100** |

Session content is 60 tokens; the session billed ~100 tokens of input
because early blocks were re-sent.

**This is a model, not an invoice.** It assumes nothing was compacted,
cleared, or truncated. Real sessions that compacted are billed less;
the estimate is an upper bound. The bill says so explicitly.

## 4. Cost

```
modeled_cost = billed_input / 1e6 * price_in
```

Only computed when the user supplies `--price-in`; ctxmeter never
invents prices. The cost line is labelled "modeled".

## 5. Utilization

```
utilization = min(session_tokens / window, 1.0)
window      = --window value, else 200,000 (labelled "assumed default")
```

## 6. Savings estimates

All savings are **content tokens that would stop occupying the window**
(never multiplied turns):

| Pattern | Savings |
|---|---|
| `DUPLICATE_FETCH` | total fetch size - newest fetch |
| `SUPERSEDED_RESULT` | the superseded result's size |
| `TOOL_RESULT_RETENTION` | the stale result's size |
| `OVERSIZED_EVENT` | event size - oversized threshold |
| `NEAR_DUPLICATE` | smaller of the pair |
| `VERBATIM_REINJECTION` | paragraph size * (copies - 1) |
| `WHITESPACE_BLOAT` | size * blank-line fraction |

The plan's total counts each event once at its best estimate across
actions, so overlapping findings never double-count.

## 7. Event identity

- Events get sequential ids `E001...` by transcript order.
- `tool_use` identity = tool name + normalized first 120 chars of
  arguments (`_fetch_key`), so two reads of different files by the same
  tool are not duplicates.
- `tool_result` identity is paired FIFO with preceding `tool_use`s when
  possible (`_pair_result_keys`), falling back to the tool name.
