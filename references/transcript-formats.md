# Transcript formats

ctxmeter auto-detects the format from the first meaningful line and
can be forced with `--format generic|anthropic|chat`. All parsing is
tolerant: malformed lines are skipped and counted (or rejected with
`--strict`), missing fields get safe defaults, and nothing from the
file is ever executed.

## generic (default)

JSONL, one event per line:

```json
{"type": "user", "source": "conversation", "content": "read config"}
{"type": "tool_use", "source": "read_file",
 "content": "{\"path\": \"config.yaml\"}"}
{"type": "tool_result", "source": "read_file", "content": "service: ...",
 "tokens": 42}
```

- `type`: `system | user | assistant | tool_use | tool_result | other`
  (unknown values become `other`).
- `source`: what produced the content - tool name, file path, URL, or
  `conversation` (defaults to `unknown`).
- `content`: string, number, list of `{text}` blocks, or JSON-able
  value (coerced, bounded).
- `tokens`: optional real provider count; sane values override the
  chars/4 estimate.

## anthropic

A single JSON body (or JSONL of bodies) in Anthropic messages shape:

```json
{
  "system": "You are an operations agent.",
  "messages": [
    {"role": "user", "content": "read the config"},
    {"role": "assistant", "content": [
      {"type": "text", "text": "reading"},
      {"type": "tool_use", "id": "t1", "name": "read_file",
       "input": {"path": "config.yaml"}}]},
    {"role": "user", "content": [
      {"type": "tool_result", "tool_use_id": "t1",
       "content": "service: checkout"}]}
  ]
}
```

- The `system` string becomes a `system` event.
- `tool_use` blocks become `tool_use` events (source = tool name,
  content = normalized input); `tool_result` blocks inherit their
  producing tool's name via `tool_use_id`.
- String content, thinking blocks, and JSONL bodies are all handled.

## chat

JSONL in chat-completions shape:

```json
{"role": "user", "content": "run the tests"}
{"role": "assistant", "content": "",
 "tool_calls": [{"function": {"name": "bash", "arguments": "pytest -q"}}]}
{"role": "tool", "name": "bash", "content": "144 passed"}
```

- `system/user/assistant` map to their event types; `tool` maps to
  `tool_result` (source = `name`).
- `tool_calls` become `tool_use` events (source = function name).
- `content` may be a string or a list of text parts.

## Detection rules

| First meaningful line | Format |
|---|---|
| JSON object with `messages` | anthropic |
| JSON object with `role` | chat |
| JSON object otherwise | generic |
| not JSON at all | generic (parser reports the failure) |

## Writing transcripts from your harness

1. Emit one event per significant block (system prompt, user message,
   assistant message, tool call, tool result).
2. Give `tool_use` and its `tool_result` the same `source`; prefer
   arguments that identify the target (path, URL, command).
3. Set `source` to the file path or URL for reads/fetches so duplicate
   detection can see them.
4. Include provider `tokens` counts when available for exact bills.
5. Never redact before export - ctxmeter redacts its own outputs, and
   pre-redacted input cannot be audited for credential hygiene.
