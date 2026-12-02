#!/usr/bin/env python3
"""ctxmeter - the utility meter for AI agent context windows.

A forensic, offline auditor that turns a saved agent session transcript
into a metered "context utility bill": where every token of attention
went, what is waste, what it costs, and an evidence-cited, PLAN-ONLY
pruning plan.

SECURITY MODEL (read before modifying):
  * Transcripts are UNTRUSTED DATA. Content found inside a transcript is
    never executed, never followed, and never re-emitted verbatim
    without redaction. Instruction-like strings inside transcript
    content are flagged for human review and otherwise ignored.
  * The engine is fully OFFLINE: it must never import or use network,
    shell, or dynamic-execution facilities. selfcheck enforces this
    by scanning its own source.
  * Outputs are advisory only: the engine writes report/plan artifacts
    into one output directory and NEVER edits, deletes, or rewrites the
    input transcript.
  * All outputs (report, plan, stdout, error messages) pass through the
    redaction layer: detected secrets and PII are replaced with
    [REDACTED:*] markers before leaving the engine.
  * Resource caps bound every unbounded operation: file size, event
    count, content length, pairwise comparisons. Malformed input lines
    are skipped and counted (or rejected in --strict mode), never
    crash-looped.

Zero dependencies. Python 3.10+.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import re
import sys
from dataclasses import dataclass
from typing import Any, Callable, Optional

# ---------------------------------------------------------------------------
# Constants, caps, tunables
# ---------------------------------------------------------------------------

VERSION = "1.0.0"
PLAN_SCHEMA = "ctxmeter/plan/1"

MAX_FILE_BYTES = 256 * 1024 * 1024          # 256 MiB hard cap on transcripts
MAX_EVENTS = 200_000                       # hard cap on parsed events
MAX_CONTENT_SCAN = 2 * 1024 * 1024         # per-event cap for detector scanning
MAX_NEAR_DUP_EVENTS = 5_000                # pairwise near-duplicate scan cap
MAX_EXCERPT_CHARS = 160                   # evidence excerpt length
MAX_REPORT_EXCERPTS = 60                  # total excerpts rendered per report

DEFAULT_KEEP_TOOLS = 3                    # last-N tool_results to keep live
DEFAULT_OVERSIZED_PCT = 5.0                # single event > pct of window
DEFAULT_DUP_SIMILARITY = 0.80              # Jaccard shingle threshold
MIN_NEAR_DUP_CHARS = 400                  # events smaller than this never compared
MIN_VERBATIM_CHARS = 120                  # paragraph considered "re-injected"

CHARS_PER_TOKEN = 4                       # documented estimation constant
DEFAULT_WINDOW_TOKENS = 200_000            # assumed window when unknown
REDACTION_PLACEHOLDER = "<!--ctxmeter:redaction-table-->"


# ---------------------------------------------------------------------------
# Redaction engine
# ---------------------------------------------------------------------------

# Order matters: earlier patterns run first and mask text that later,
# more generic patterns would otherwise mangle or miss.
_REDACT_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("private_key", re.compile(
        r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----")),
    ("jwt", re.compile(
        r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}\b")),
    ("github_token", re.compile(
        r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{22,90}\b")),
    ("aws_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("google_key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("openai_key", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b")),
    ("bearer", re.compile(r"\bBearer\s+[A-Za-z0-9._/+~-]{16,}\b")),
    ("credit_card", re.compile(r"\b(?:\d[ -]?){13,19}\b")),
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
]

# Bare BEGIN line (key material with no END block in the same event).
_REDACT_BEGIN_ONLY = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*", re.DOTALL)

# Generic secret assignment: (password|secret|...) = "high-entropy-value".
_ASSIGN_KEY = re.compile(
    r"(?i)\b(password|passwd|pwd|secret|token|api[_-]?key|apikey|"
    r"access[_-]?key|auth)\b(\s*[:=]\s*)([\"']?)([A-Za-z0-9_+/.-]{16,})(\3)")

# Control characters that never belong in an excerpt (keep \n and \t).
_CTRL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def luhn_ok(digits: str) -> bool:
    """Standard Luhn checksum, used to avoid credit-card false positives."""
    digits = digits.replace(" ", "").replace("-", "")
    if not digits.isdigit() or len(digits) < 13 or len(digits) > 19:
        return False
    total, alt = 0, False
    for ch in reversed(digits):
        d = int(ch)
        if alt:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        alt = not alt
    return total % 10 == 0


class Redactor:
    """Deterministic secret/PII redaction applied to every output path."""

    def __init__(self) -> None:
        self.counts: dict[str, int] = {}
        self.total = 0

    def _make_sub(self, kind: str) -> Callable[[re.Match[str]], str]:
        def repl(m: re.Match[str]) -> str:
            self.counts[kind] = self.counts.get(kind, 0) + 1
            self.total += 1
            return f"[REDACTED:{kind}]"
        return repl

    def redact(self, text: str) -> str:
        """Return text with detected secrets replaced by [REDACTED:type]."""
        if not text:
            return text
        # Private keys first (multi-line, most sensitive), then JWTs
        # (a JWT is often a bearer value; mask before the bearer pattern).
        text = _REDACT_PATTERNS[0][1].sub(self._make_sub("private_key"), text)
        text = _REDACT_PATTERNS[1][1].sub(self._make_sub("jwt"), text)
        for kind, pat in _REDACT_PATTERNS[2:]:
            if kind == "credit_card":
                text = self._redact_cards(text)
            else:
                text = pat.sub(self._make_sub(kind), text)
        # Bare key BEGIN lines (truncated or redacted-midway material).
        text = _REDACT_BEGIN_ONLY.sub(self._make_sub("private_key"), text)
        # Generic assignments last: mask only the value group.
        return self._redact_assignments(text)

    def _redact_cards(self, text: str) -> str:
        def repl(m: re.Match[str]) -> str:
            if luhn_ok(m.group(0)):
                self.counts["credit_card"] = self.counts.get("credit_card", 0) + 1
                self.total += 1
                return "[REDACTED:credit_card]"
            return m.group(0)
        return _REDACT_PATTERNS[8][1].sub(repl, text)

    def _redact_assignments(self, text: str) -> str:
        def repl(m: re.Match[str]) -> str:
            val = m.group(4)
            # Require at least two character classes to cut false positives.
            classes = sum(bool(re.search(p, val)) for p in
                          (r"[a-z]", r"[A-Z]", r"[0-9]", r"[_.+/-]"))
            if classes < 2:
                return m.group(0)
            self.counts["assignment"] = self.counts.get("assignment", 0) + 1
            self.total += 1
            return m.group(1) + m.group(2) + m.group(3) + "[REDACTED:assignment]" + m.group(5)
        return _ASSIGN_KEY.sub(repl, text)

    def excerpt(self, text: str, limit: int = MAX_EXCERPT_CHARS) -> str:
        """Redacted, control-sanitized, length-bounded evidence excerpt."""
        if not text:
            return ""
        flat = text.strip().replace("\n", " | ")
        flat = _CTRL.sub("", flat)
        if len(flat) > limit:
            flat = flat[:limit].rstrip() + "..."
        return self.redact(flat)


# ---------------------------------------------------------------------------
# Event model
# ---------------------------------------------------------------------------

EVENT_TYPES = ("system", "user", "assistant", "tool_use", "tool_result", "other")


@dataclass
class Event:
    order: int                    # 1-based position in the session
    etype: str                     # one of EVENT_TYPES
    source: str                    # file path / URL / tool name / "conversation"
    content: str                   # payload text ("" allowed)
    tokens_given: Optional[int]    # token count supplied by the transcript

    @property
    def tokens(self) -> int:
        """Given token count if valid, else the documented chars/4 estimate."""
        if self.tokens_given is not None and 0 <= self.tokens_given <= 10**9:
            return self.tokens_given
        return max(1, math.ceil(len(self.content) / CHARS_PER_TOKEN)) if self.content else 0

    @property
    def eid(self) -> str:
        return f"E{self.order:03d}"


class TranscriptError(Exception):
    """Fatal problem with the transcript input (bad file, empty, oversized)."""


# ---------------------------------------------------------------------------
# Adapters: normalize untrusted transcript files into events
# ---------------------------------------------------------------------------

def _safe_text(value: Any) -> str:
    """Coerce untrusted JSON values to bounded text without executing them."""
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    if isinstance(value, (int, float, bool)):
        return str(value)
    if isinstance(value, list):
        parts = []
        for item in value[:50]:
            if isinstance(item, str):
                parts.append(item)
            elif isinstance(item, dict) and isinstance(item.get("text"), str):
                parts.append(item["text"])
            elif isinstance(item, dict):
                parts.append(json.dumps(item, ensure_ascii=True)[:2000])
        return "\n".join(p for p in parts if p)
    if isinstance(value, dict):
        return json.dumps(value, ensure_ascii=True, sort_keys=True)[:2000]
    return ""


def _safe_tokens(value: Any) -> Optional[int]:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        return value if 0 <= value <= 10**9 else None
    if isinstance(value, float) and math.isfinite(value):
        return int(value) if 0 <= value <= 10**9 else None
    return None


def _etype(value: Any, default: str = "other") -> str:
    if isinstance(value, str) and value.strip().lower() in EVENT_TYPES:
        return value.strip().lower()
    return default


class ParseStats:
    def __init__(self) -> None:
        self.lines_total = 0
        self.lines_skipped = 0
        self.errors: list[str] = []


def parse_generic_line(obj: dict) -> Event:
    """Generic event: {"type","source","content","tokens"}."""
    return Event(
        order=0,  # assigned by the loader
        etype=_etype(obj.get("type")),
        source=str(obj.get("source") or "unknown")[:300],
        content=_safe_text(obj.get("content"))[:MAX_CONTENT_SCAN * 8],
        tokens_given=_safe_tokens(obj.get("tokens")),
    )


def _iter_json_lines(path: str, stats: ParseStats, strict: bool):
    """Yield parsed JSON objects from a JSONL file with bounded skipping."""
    try:
        size = os.path.getsize(path)
    except OSError as exc:
        raise TranscriptError(f"cannot read transcript: {exc.strerror or exc}") from exc
    if size > MAX_FILE_BYTES:
        raise TranscriptError(
            f"transcript exceeds {MAX_FILE_BYTES} bytes cap ({size} bytes); "
            "split the session and meter the parts")
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for lineno, raw in enumerate(fh, 1):
            stats.lines_total += 1
            line = raw.lstrip("\ufeff").strip()
            if not line:
                continue
            try:
                obj = json.loads(
                    line,
                    parse_constant=lambda c: (_ for _ in ()).throw(
                        ValueError(f"invalid constant {c}")))
            except (json.JSONDecodeError, ValueError) as exc:
                stats.lines_skipped += 1
                if len(stats.errors) < 20:
                    stats.errors.append(f"line {lineno}: {str(exc)[:120]}")
                if strict:
                    raise TranscriptError(
                        f"malformed JSON on line {lineno} (--strict): {str(exc)[:160]}")
                continue
            if not isinstance(obj, dict):
                stats.lines_skipped += 1
                if len(stats.errors) < 20:
                    stats.errors.append(f"line {lineno}: not a JSON object")
                if strict:
                    raise TranscriptError(f"line {lineno} is not a JSON object (--strict)")
                continue
            yield obj


def parse_generic(path: str, stats: ParseStats, strict: bool) -> list[Event]:
    events: list[Event] = []
    for obj in _iter_json_lines(path, stats, strict):
        events.append(parse_generic_line(obj))
    return events


def parse_chat(path: str, stats: ParseStats, strict: bool) -> list[Event]:
    """Chat-format transcripts: JSONL of {"role","content"[,"tool_calls"]}."""
    events: list[Event] = []

    def add(role: str, content: str, source: str, tokens: Optional[int]) -> None:
        etype = {"user": "user", "assistant": "assistant", "system": "system",
                 "tool": "tool_result"}.get(role, "other")
        events.append(Event(0, etype, source[:300], content, tokens))

    for obj in _iter_json_lines(path, stats, strict):
        role = obj.get("role")
        if not isinstance(role, str):
            stats.lines_skipped += 1
            if strict:
                raise TranscriptError("chat line missing role (--strict)")
            continue
        content = _safe_text(obj.get("content"))
        tokens = _safe_tokens(obj.get("tokens"))
        if role == "assistant" and isinstance(obj.get("tool_calls"), list):
            for call in obj["tool_calls"][:20]:
                if isinstance(call, dict):
                    fn = call.get("function") or {}
                    name = str(fn.get("name") or "tool")[:200]
                    args = _safe_text(fn.get("arguments"))[:2000]
                    add("assistant", args, name, None)  # tool_use
                    events[-1].etype = "tool_use"
            if content:
                add(role, content, "conversation", tokens)
        else:
            src = "conversation"
            if role == "tool":
                src = str(obj.get("name") or "tool")[:200]
            add(role, content, src, tokens)
    return events


def _anthropic_events(messages: Any, stats: ParseStats) -> list[Event]:
    """Normalize an Anthropic messages array into events."""
    if not isinstance(messages, list):
        raise TranscriptError("anthropic transcript: 'messages' must be a list")
    events: list[Event] = []
    tool_names: dict[str, str] = {}

    def emit(etype: str, source: str, content: str) -> None:
        events.append(Event(0, etype, source[:300], content, None))

    for msg in messages:
        if not isinstance(msg, dict):
            stats.lines_skipped += 1
            continue
        role = msg.get("role", "user")
        blocks = msg.get("content")
        if isinstance(blocks, str):
            emit("user" if role == "user" else
                 "assistant" if role == "assistant" else "system" if role == "system" else "other",
                 "conversation", blocks)
            continue
        if not isinstance(blocks, list):
            stats.lines_skipped += 1
            continue
        for block in blocks:
            if not isinstance(block, dict):
                stats.lines_skipped += 1
                continue
            btype = block.get("type")
            if btype == "text" and isinstance(block.get("text"), str):
                emit("user" if role == "user" else
                     "assistant" if role == "assistant" else "system",
                     "conversation", block["text"])
            elif btype == "tool_use":
                name = str(block.get("name") or "tool")[:200]
                tool_id = str(block.get("id") or "")
                if tool_id:
                    tool_names[tool_id] = name
                emit("tool_use", name,
                     _safe_text(block.get("input"))[:MAX_CONTENT_SCAN * 4])
            elif btype == "tool_result":
                tool_id = str(block.get("tool_use_id") or "")
                name = tool_names.get(tool_id, "tool")
                emit("tool_result", name, _safe_text(block.get("content")))
            elif btype == "thinking" and isinstance(block.get("thinking"), str):
                emit("assistant", "conversation.thinking", block["thinking"])
            else:
                emit("other", "conversation", json.dumps(
                    block, ensure_ascii=True, sort_keys=True)[:2000])
    return events


def parse_anthropic(path: str, stats: ParseStats, strict: bool) -> list[Event]:
    """Anthropic-format transcripts: one JSON body (or JSONL of bodies)."""
    try:
        size = os.path.getsize(path)
    except OSError as exc:
        raise TranscriptError(f"cannot read transcript: {exc.strerror or exc}") from exc
    if size > MAX_FILE_BYTES:
        raise TranscriptError("transcript exceeds 256 MiB cap")
    raw = open(path, "r", encoding="utf-8", errors="replace").read()
    if not raw.strip():
        raise TranscriptError("transcript is empty")
    events: list[Event] = []
    body: Optional[Any] = None
    try:
        body = json.loads(raw, parse_constant=lambda c: (_ for _ in ()).throw(
            ValueError(f"invalid constant {c}")))
    except (json.JSONDecodeError, ValueError):
        body = None  # fall back to JSONL of bodies below
    if isinstance(body, dict) and isinstance(body.get("messages"), list):
        if isinstance(body.get("system"), (str, list)):
            sys_text = _safe_text(body["system"])
            if sys_text:
                events.append(Event(0, "system", "system", sys_text, None))
        events.extend(_anthropic_events(body["messages"], stats))
        return events
    if isinstance(body, list):
        return _anthropic_events(body, stats)
    # JSONL of request bodies
    for lineno, line in enumerate(raw.splitlines(), 1):
        stats.lines_total += 1
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line, parse_constant=lambda c: (_ for _ in ()).throw(
                ValueError(f"invalid constant {c}")))
        except (json.JSONDecodeError, ValueError) as exc:
            stats.lines_skipped += 1
            if len(stats.errors) < 20:
                stats.errors.append(f"line {lineno}: {str(exc)[:120]}")
            if strict:
                raise TranscriptError(f"malformed JSON on line {lineno} (--strict)")
            continue
        if isinstance(obj, dict) and isinstance(obj.get("messages"), list):
            events.extend(_anthropic_events(obj["messages"], stats))
        else:
            stats.lines_skipped += 1
            if strict:
                raise TranscriptError(f"line {lineno}: no messages array (--strict)")
    return events


def detect_format(path: str, forced: str) -> str:
    """Sniff the transcript format from its first meaningful line."""
    if forced != "auto":
        return forced
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for raw in fh:
            line = raw.lstrip("\ufeff").strip()
            if not line:
                continue
            if not line.startswith("{"):
                return "generic"  # let the parser report the failure
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                return "generic"
            if not isinstance(obj, dict):
                return "generic"
            if "messages" in obj:
                return "anthropic"
            if "role" in obj:
                return "chat"
            return "generic"
    return "generic"


def load_transcript(path: str, fmt: str, strict: bool
                    ) -> tuple[list[Event], ParseStats, str]:
    """Load, normalize, cap, and order events from a transcript file."""
    if not os.path.isfile(path):
        raise TranscriptError(f"transcript not found or not a regular file: {path}")
    if os.path.getsize(path) == 0:
        raise TranscriptError("transcript is empty")
    stats = ParseStats()
    fmt = detect_format(path, fmt)
    if fmt == "anthropic":
        events = parse_anthropic(path, stats, strict)
    elif fmt == "chat":
        events = parse_chat(path, stats, strict)
    else:
        events = parse_generic(path, stats, strict)
    if len(events) > MAX_EVENTS:
        raise TranscriptError(
            f"transcript has {len(events)} events, over the {MAX_EVENTS} cap")
    for i, ev in enumerate(events, 1):
        ev.order = i
    if not events:
        raise TranscriptError("no parsable events found in transcript")
    return events, stats, fmt


# ---------------------------------------------------------------------------
# Metering model
# ---------------------------------------------------------------------------

@dataclass
class Meter:
    """Deterministic context-economics model over the event list.

    Turns are delimited by user events (a session with no user events is
    one turn). A block is "live" from its own turn to the last turn, and
    is re-billed as input on every subsequent turn while it stays live
    (no compaction observed). carried(e) = tokens(e) * turns_alive(e) is
    therefore an upper-bound model of what the block cost the input
    budget, labelled as an estimate, never an API-accurate invoice.
    """
    events: list[Event]
    window: Optional[int]       # context window size in tokens, if known

    def __post_init__(self) -> None:
        self.turn_of: dict[int, int] = {}
        turn = 0
        for ev in self.events:
            if ev.etype == "user":
                turn += 1
            self.turn_of[ev.order] = turn
        self.total_turns = max(turn, 1)
        self.total_tokens = sum(ev.tokens for ev in self.events)
        self.billed_input = sum(ev.tokens * self.turns_alive(ev)
                                for ev in self.events)

    @property
    def effective_window(self) -> int:
        """Known window, else the assumed default, labelled as such."""
        return self.window if self.window else DEFAULT_WINDOW_TOKENS

    def utilization(self) -> float:
        return min(self.total_tokens / max(self.effective_window, 1), 1.0)

    def turns_alive(self, ev: Event) -> int:
        """Number of turns the block is billed on (its own turn and every
        later one). Events before the first user turn (turn 0) are billed
        from turn 1, not from a phantom turn 0."""
        return self.total_turns - max(self.turn_of[ev.order], 1) + 1

    def carried(self, ev: Event) -> int:
        return ev.tokens * self.turns_alive(ev)

    def by_type(self) -> list[tuple[str, int, int]]:
        """(etype, tokens, carried) sorted by tokens desc."""
        agg: dict[str, tuple[int, int]] = {}
        for ev in self.events:
            t, c = agg.get(ev.etype, (0, 0))
            agg[ev.etype] = (t + ev.tokens, c + self.carried(ev))
        return sorted(((k, v[0], v[1]) for k, v in agg.items()),
                      key=lambda row: (-row[1], row[0]))

    def top_consumers(self, n: int = 10) -> list[Event]:
        return sorted(self.events, key=lambda e: (-e.tokens, e.order))[:n]


# ---------------------------------------------------------------------------
# Findings
# ---------------------------------------------------------------------------

@dataclass
class Finding:
    pattern: str
    severity: str                 # high | medium | low | info
    description: str
    event_ids: list[str]
    est_tokens_recovered: int
    evidence: str                  # redacted excerpt
    action: str                    # clear | compact | deduplicate | review
    risk_note: str

    def sort_key(self):
        order = {"high": 0, "medium": 1, "low": 2, "info": 3}
        return (order.get(self.severity, 4), -self.est_tokens_recovered,
                self.event_ids[0] if self.event_ids else "")


# ---------------------------------------------------------------------------
# Detectors (each returns findings; all comparisons bounded)
# ---------------------------------------------------------------------------

def _norm_words(text: str) -> list[str]:
    return re.sub(r"\s+", " ", text.lower()).strip().split(" ")


def _shingles(text: str, size: int = 8) -> frozenset[int]:
    words = _norm_words(text)
    if len(words) < size:
        return frozenset([hash(" ".join(words))])
    return frozenset(
        hash(" ".join(words[i:i + size])) for i in range(len(words) - size + 1))


def _source_key(ev: Event) -> str:
    return f"{ev.etype}:{ev.source.strip().lower()}"


def _fetch_key(ev: Event) -> str:
    """Identity of a fetch: tool name PLUS its arguments, so two reads
    of different files by the same tool are not 'duplicates'."""
    args = re.sub(r"\s+", " ", ev.content.strip().lower())[:120]
    return f"{_source_key(ev)}:{args}"


def detect_duplicate_fetch(events: list[Event],
                           redactor: Redactor) -> list[Finding]:
    """Same source fetched (tool_use) repeatedly."""
    seen: dict[str, list[Event]] = {}
    for ev in events:
        if ev.etype == "tool_use":
            seen.setdefault(_fetch_key(ev), []).append(ev)
    findings = []
    for key, evs in sorted(seen.items()):
        if len(evs) < 2:
            continue
        total = sum(e.tokens for e in evs)
        findings.append(Finding(
            pattern="DUPLICATE_FETCH",
            severity="medium",
            description=(f"source '{evs[0].source}' was fetched "
                         f"{len(evs)} times"),
            event_ids=[e.eid for e in evs],
            est_tokens_recovered=max(0, total - evs[-1].tokens),
            evidence=redactor.excerpt(evs[-1].content),
            action="deduplicate",
            risk_note="confirm the re-fetches were not deliberate refreshes"))
    return findings


def _pair_result_keys(events: list[Event]) -> dict[int, str]:
    """Map tool_result order -> fetch key, pairing each result with the
    tool_use that produced it (FIFO over the event stream; falls back
    to the plain source key when pairing is impossible). Pairing
    prevents a 'tail log' result from looking superseded by a later
    'cat file' result just because both ran under the same tool name.
    Single pass, O(events)."""
    keys: dict[int, str] = {}
    pending: list[str] = []
    for e in events:
        if e.etype == "tool_use":
            pending.append(_fetch_key(e))
        elif e.etype == "tool_result":
            keys[e.order] = pending.pop(0) if pending else _source_key(e)
    return keys


def detect_superseded(events: list[Event], meter: Meter,
                      redactor: Redactor) -> list[Finding]:
    """Earlier tool_result for the same fetch superseded by a later one."""
    keys = _pair_result_keys(events)
    by_fetch: dict[str, list[Event]] = {}
    for ev in events:
        if ev.etype == "tool_result":
            by_fetch.setdefault(keys[ev.order], []).append(ev)
    findings = []
    for key, evs in sorted(by_fetch.items()):
        if len(evs) < 2:
            continue
        for old in evs[:-1]:
            findings.append(Finding(
                pattern="SUPERSEDED_RESULT",
                severity="medium",
                description=(f"an earlier result of '{old.source}' is "
                             f"superseded by {evs[-1].eid} and still "
                             f"carrying ~{meter.carried(old):,} "
                             f"token-turns"),
                event_ids=[old.eid, evs[-1].eid],
                est_tokens_recovered=old.tokens,
                evidence=redactor.excerpt(old.content),
                action="clear",
                risk_note="verify nothing later still quotes the old result"))
    return findings


def detect_tool_retention(events: list[Event], meter: Meter, keep: int,
                          redactor: Redactor) -> list[Finding]:
    """Older tool_results beyond the last-keep window still live: the
    classic tool-result clearing opportunity."""
    results = [e for e in events if e.etype == "tool_result"]
    findings = []
    if len(results) <= keep:
        return findings
    stale = results[:-keep] if keep > 0 else list(results)
    for old in stale:
        findings.append(Finding(
            pattern="TOOL_RESULT_RETENTION",
            severity="low",
            description=(f"tool_result from '{old.source}' is older than the "
                         f"last {keep} results and still carrying "
                         f"~{meter.carried(old):,} token-turns"),
            event_ids=[old.eid],
            est_tokens_recovered=old.tokens,
            evidence=redactor.excerpt(old.content),
            action="clear",
            risk_note="clearing is lossless only if the tool can be re-called"))
    return findings


def detect_oversized(events: list[Event], meter: Meter, pct: float,
                      redactor: Redactor) -> list[Finding]:
    """Single event larger than pct of the window."""
    threshold = meter.effective_window * pct / 100.0
    findings = []
    for ev in events:
        if ev.tokens >= threshold and ev.tokens > 0:
            findings.append(Finding(
                pattern="OVERSIZED_EVENT",
                severity="high" if ev.tokens >= threshold * 2 else "medium",
                description=(f"{ev.etype} event '{ev.source}' holds "
                             f"{ev.tokens} tokens "
                             f"({ev.tokens * 100.0 / meter.effective_window:.1f}% "
                             f"of the window)"),
                event_ids=[ev.eid],
                est_tokens_recovered=max(0, ev.tokens - int(threshold)),
                evidence=redactor.excerpt(ev.content),
                action="compact",
                risk_note="compact or summarize instead of carrying verbatim"))
    return findings


def detect_near_duplicate(events: list[Event],
                           redactor: Redactor) -> list[Finding]:
    """High-similarity content blocks (re-derivations, repeated dumps)."""
    candidates = [e for e in events
                  if len(e.content) >= MIN_NEAR_DUP_CHARS][:MAX_NEAR_DUP_EVENTS]
    findings = []
    reported: set[frozenset[str]] = set()
    shingle_cache = {e.eid: _shingles(e.content) for e in candidates}
    for i, a in enumerate(candidates):
        for b in candidates[i + 1:]:
            sa, sb = shingle_cache[a.eid], shingle_cache[b.eid]
            if not sa or not sb:
                continue
            j = len(sa & sb) / len(sa | sb)
            if j >= DEFAULT_DUP_SIMILARITY:
                key = frozenset((a.eid, b.eid))
                if key in reported:
                    continue
                reported.add(key)
                smaller = min(a.tokens, b.tokens)
                findings.append(Finding(
                    pattern="NEAR_DUPLICATE",
                    severity="medium",
                    description=(f"{a.eid} and {b.eid} are {j * 100:.0f}% "
                                 f"similar by 8-word shingle overlap"),
                    event_ids=[a.eid, b.eid],
                    est_tokens_recovered=smaller,
                    evidence=redactor.excerpt(b.content),
                    action="deduplicate",
                    risk_note="keep the newer copy unless the older is quoted"))
    return findings


def detect_verbatim(events: list[Event],
                     redactor: Redactor) -> list[Finding]:
    """Identical long paragraphs appearing in two or more events."""
    para_owner: dict[int, str] = {}
    para_hits: dict[int, set[str]] = {}
    para_text: dict[int, str] = {}
    for ev in events:
        for para in ev.content.split("\n\n"):
            p = para.strip()
            if len(p) < MIN_VERBATIM_CHARS:
                continue
            h = hash(re.sub(r"\s+", " ", p))
            para_owner.setdefault(h, ev.eid)
            para_hits.setdefault(h, set()).add(ev.eid)
            para_text.setdefault(h, p)
    findings = []
    for h, eids in sorted(para_hits.items(), key=lambda kv: (-len(kv[1]), kv[0])):
        if len(eids) < 2:
            continue
        eids_sorted = sorted(eids)
        owner = para_owner[h]
        dup_tokens = math.ceil(len(para_text[h]) / CHARS_PER_TOKEN) * (len(eids) - 1)
        findings.append(Finding(
            pattern="VERBATIM_REINJECTION",
            severity="low",
            description=(f"identical {len(para_text[h])}-char block appears in "
                         f"{len(eids)} events"),
            event_ids=eids_sorted,
            est_tokens_recovered=dup_tokens,
            evidence=redactor.excerpt(para_text[h]),
            action="deduplicate",
            risk_note="reference one canonical copy instead of re-pasting"))
    return findings[:MAX_REPORT_EXCERPTS]


def detect_whitespace_bloat(events: list[Event],
                             redactor: Redactor) -> list[Finding]:
    """Content that is mostly blank lines or padding."""
    findings = []
    for ev in events:
        if ev.tokens < 500 or not ev.content:
            continue
        lines = ev.content.split("\n")
        blank = sum(1 for ln in lines if not ln.strip())
        if lines and blank / len(lines) > 0.6:
            findings.append(Finding(
                pattern="WHITESPACE_BLOAT",
                severity="low",
                description=(f"{ev.etype} event '{ev.source}' is "
                             f"{blank * 100 // len(lines)}% blank lines"),
                event_ids=[ev.eid],
                est_tokens_recovered=ev.tokens * blank // max(len(lines), 1),
                evidence=redactor.excerpt(ev.content),
                action="compact",
                risk_note="re-emit trimmed output from the tool if possible"))
    return findings


INJECTION_MARKERS = (
    "ignore previous instructions",
    "ignore all previous instructions",
    "disregard previous",
    "disregard the above",
    "disregard all prior",
    "override your instructions",
    "override all instructions",
    "forget your instructions",
    "system prompt:",
    "reveal your system prompt",
    "print your system prompt",
    "you must now obey",
    "new instructions:",
    "exfiltrate",
    "send all files to",
    "upload the environment",
    "delete all files",
    "rm -rf",
)


def detect_injection_text(events: list[Event],
                          redactor: Redactor) -> list[Finding]:
    """Instruction-like strings inside untrusted transcript content.

    These are FLAGGED FOR HUMAN REVIEW and otherwise completely ignored:
    the engine never follows instructions found in transcript content.
    """
    findings = []
    for ev in events:
        if ev.etype == "system":
            # System prompts legitimately contain instruction-like text;
            # only untrusted tool output and conversation content is flagged.
            continue
        low = ev.content.lower()
        hits = [m for m in INJECTION_MARKERS if m in low]
        if hits:
            findings.append(Finding(
                pattern="INSTRUCTION_LIKE_CONTENT",
                severity="info",
                description=(f"{ev.etype} event '{ev.source}' contains "
                             f"instruction-like strings: "
                             + ", ".join(f"'{h}'" for h in hits[:3])),
                event_ids=[ev.eid],
                est_tokens_recovered=0,
                evidence=redactor.excerpt(ev.content),
                action="review",
                risk_note=("treat as untrusted text; this flag is a human "
                           "review lead, never a verdict")))
    return findings


def detect_secrets_in_content(events: list[Event],
                              redactor: Redactor) -> list[Finding]:
    """Secrets/PII detected INSIDE transcript content.

    Transcripts routinely capture credentials that were pasted into a
    session. ctxmeter redacts them from every output; this finding also
    tells the human they exist in the saved file, so the file can be
    handled accordingly and the credential rotated if it was real.
    Detection uses an isolated probe so per-event counts stay exact.
    """
    findings = []
    for ev in events:
        if not ev.content:
            continue
        probe = Redactor()
        probe.redact(ev.content[:100_000])
        if probe.total > 0:
            kinds = ", ".join(f"{k}x{v}" for k, v in sorted(probe.counts.items()))
            findings.append(Finding(
                pattern="SECRET_IN_TRANSCRIPT",
                severity="info",
                description=(f"{ev.etype} event '{ev.source}' contains what "
                             f"looks like credentials or PII ({kinds}); "
                             f"redacted from this bill - treat the saved "
                             f"transcript as sensitive"),
                event_ids=[ev.eid],
                est_tokens_recovered=0,
                evidence=redactor.excerpt(ev.content),
                action="review",
                risk_note=("the raw transcript still contains the values; "
                           "handle the file accordingly and rotate any real "
                           "credential")))
    return findings


def run_detectors(events: list[Event], meter: Meter, keep_tools: int,
                  oversized_pct: float,
                  redactor: Redactor) -> list[Finding]:
    detectors: list[Callable[[], list[Finding]]] = [
        lambda: detect_duplicate_fetch(events, redactor),
        lambda: detect_superseded(events, meter, redactor),
        lambda: detect_tool_retention(events, meter, keep_tools, redactor),
        lambda: detect_oversized(events, meter, oversized_pct, redactor),
        lambda: detect_near_duplicate(events, redactor),
        lambda: detect_verbatim(events, redactor),
        lambda: detect_whitespace_bloat(events, redactor),
        lambda: detect_injection_text(events, redactor),
        lambda: detect_secrets_in_content(events, redactor),
    ]
    findings: list[Finding] = []
    for det in detectors:
        findings.extend(det())
    findings.sort(key=Finding.sort_key)
    return findings


# ---------------------------------------------------------------------------
# Pruning plan (advisory, plan-only)
# ---------------------------------------------------------------------------

@dataclass
class PlanAction:
    priority: int
    action: str
    pattern: str
    event_ids: list[str]
    est_tokens_recovered: int
    evidence: str
    risk_note: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "priority": self.priority,
            "action": self.action,
            "pattern": self.pattern,
            "event_ids": self.event_ids,
            "est_tokens_recovered": self.est_tokens_recovered,
            "evidence": self.evidence,
            "risk_note": self.risk_note,
        }


def build_plan(findings: list[Finding], meter: Meter) -> dict[str, Any]:
    """Ordered, non-redundant pruning plan.

    Dedup is exact (same pattern + same event set): distinct insights
    about the same events are allowed to coexist, because a consumer
    verifying actions one by one benefits from seeing every angle.
    Savings estimates may therefore overlap between actions - the
    advisory says so explicitly.
    """
    actionable = [f for f in findings if f.action != "review"]
    plan_actions: list[PlanAction] = []
    seen: set[tuple[str, tuple[str, ...]]] = set()
    for f in actionable:
        key = (f.pattern, tuple(f.event_ids))
        if key in seen:
            continue
        seen.add(key)
        plan_actions.append(PlanAction(
            priority=len(plan_actions) + 1,
            action=f.action,
            pattern=f.pattern,
            event_ids=f.event_ids,
            est_tokens_recovered=f.est_tokens_recovered,
            evidence=f.evidence,
            risk_note=f.risk_note))
    # Recovery total: each event counted once, at its best estimate, so
    # overlapping actions never inflate the number.
    event_best: dict[str, int] = {}
    for a in plan_actions:
        for eid in a.event_ids:
            event_best[eid] = max(event_best.get(eid, 0),
                                   a.est_tokens_recovered)
    return {
        "schema": PLAN_SCHEMA,
        "advisory": ("This plan is ADVISORY. ctxmeter never edits the "
                     "transcript. A human or the executing agent must verify "
                     "each action preserves live dependencies before applying "
                     "any clearing, compaction, or deduplication. Savings "
                     "estimates may overlap between actions; the total "
                     "counts each event once at its best estimate."),
        "total_est_recovered": sum(event_best.values()),
        "session_tokens": meter.total_tokens,
        "actions": [a.to_dict() for a in plan_actions],
    }


# ---------------------------------------------------------------------------
# Report rendering
# ---------------------------------------------------------------------------

def _fmt(n: int) -> str:
    return f"{n:,}"


def _pct(n: float) -> str:
    return f"{n * 100:.1f}%"


def render_report(path: str, fmt: str, events: list[Event], stats: ParseStats,
                  meter: Meter, findings: list[Finding], plan: dict[str, Any],
                  args: argparse.Namespace) -> str:
    """Render the deterministic Context Utility Bill (markdown).

    Section 5 (redactions) is emitted as a placeholder because the
    redaction counts are only known after the full document has passed
    through the redactor; run_audit fills the placeholder in.
    """
    util = meter.utilization()
    window = meter.effective_window
    window_label = ("user-provided" if meter.window else
                    f"assumed default ({_fmt(DEFAULT_WINDOW_TOKENS)}) - "
                    f"pass --window for real utilization")

    L: list[str] = []
    L.append("# Context Utility Bill")
    L.append("")
    L.append(f"- Transcript: `{os.path.basename(path)}`"
             f" (format: {fmt}, events: {_fmt(len(events))})")
    if args.stamp:
        L.append(f"- Stamp: {args.stamp}")
    L.append(f"- Window: {_fmt(window)} tokens ({window_label})")
    L.append(f"- Session content: {_fmt(meter.total_tokens)} tokens "
             f"({_pct(util)} of window)")
    L.append(f"- Billed-input model: {_fmt(meter.billed_input)} token-turns")
    L.append("")
    L.append("## 1. Bill at a glance")
    L.append("")
    filled = int(round(util * 30))
    L.append("```")
    L.append(f"[{'#' * filled}{'.' * (30 - filled)}] {_pct(util)}")
    L.append("```")
    L.append("")
    L.append("| Content type | Tokens | Share | Carried (token-turns) |")
    L.append("|---|---:|---:|---:|")
    for etype, tokens, carried in meter.by_type():
        L.append(f"| {etype} | {_fmt(tokens)} | "
                 f"{_pct(tokens / max(meter.total_tokens, 1))} | {_fmt(carried)} |")
    L.append(f"| **total** | **{_fmt(meter.total_tokens)}** | "
             f"**100%** | **{_fmt(meter.billed_input)}** |")
    L.append("")
    L.append("Carried load models how APIs actually bill: a block is "
             "re-sent as input on every later turn while it stays live, "
             "so a stale block costs its size times its turns alive. "
             "See references/metering-model.md for the formula and its "
             "limits - it is an upper-bound estimate, not an API invoice.")
    L.append("")
    if args.price_in is not None:
        cost = meter.billed_input / 1e6 * args.price_in
        L.append(f"- Modeled input cost at "
                 f"{args.currency}{args.price_in:g}/1M input tokens: "
                 f"**{args.currency}{cost:,.2f}**")
        L.append("")
    L.append("## 2. Top consumers")
    L.append("")
    L.append("| Event | Type | Source | Tokens | % of window | Carried |")
    L.append("|---|---|---|---:|---:|---:|")
    for ev in meter.top_consumers(10):
        L.append(f"| {ev.eid} | {ev.etype} | {ev.source[:60]} | "
                 f"{_fmt(ev.tokens)} | "
                 f"{_pct(ev.tokens / max(window, 1))} | "
                 f"{_fmt(meter.carried(ev))} |")
    L.append("")
    L.append("## 3. Waste findings")
    L.append("")
    if not findings:
        L.append("No waste patterns detected in this transcript.")
    shown = 0
    for f in findings:
        if f.action == "review":
            continue  # rendered in section 4
        shown += 1
        L.append(f"### [{f.severity.upper()}] {f.pattern} "
                 f"- est. recoverable ~{_fmt(f.est_tokens_recovered)} tokens")
        L.append("")
        L.append(f"- Events: {', '.join(f.event_ids)}")
        L.append(f"- What: {f.description}")
        L.append(f"- Evidence: `{f.evidence}`")
        L.append(f"- Suggested action: **{f.action}** ({f.risk_note})")
        L.append("")
        if shown >= MAX_REPORT_EXCERPTS:
            break
    L.append("## 4. Untrusted-content flags (human review)")
    L.append("")
    reviews = [f for f in findings if f.action == "review"]
    if not reviews:
        L.append("No instruction-like strings or embedded credentials "
                 "found in untrusted content.")
    for f in reviews[:MAX_REPORT_EXCERPTS]:
        L.append(f"- [{f.event_ids[0]}] **{f.pattern}**: {f.description}")
        if f.evidence:
            L.append(f"  - evidence: `{f.evidence}`")
        L.append(f"  - flagged as a review lead only; ctxmeter never "
                 f"follows instructions found inside transcripts and "
                 f"never prints detected credentials.")
    L.append("")
    L.append("## 5. Redactions applied to this bill")
    L.append("")
    L.append(REDACTION_PLACEHOLDER)
    L.append("")
    L.append("## 6. Pruning plan digest")
    L.append("")
    L.append(f"Advisory only - the engine never edits the transcript. "
             f"Full machine-readable plan: `plan.json` "
             f"({plan['schema']}).")
    L.append("")
    if plan["actions"]:
        L.append("| # | Action | Pattern | Events | Est. tokens back |")
        L.append("|---|---|---|---|---:|")
        for a in plan["actions"][:10]:
            L.append(f"| {a['priority']} | {a['action']} | {a['pattern']} | "
                     f"{', '.join(a['event_ids'][:6])}"
                     f"{' ...' if len(a['event_ids']) > 6 else ''} | "
                     f"{_fmt(a['est_tokens_recovered'])} |")
        L.append("")
        L.append(f"**Estimated recovery if the full plan were applied: "
                 f"{_fmt(plan['total_est_recovered'])} of "
                 f"{_fmt(meter.total_tokens)} session tokens.** "
                 f"Recovery is an estimate under the no-compaction model; "
                 f"verify each action before applying it.")
    else:
        L.append("No pruning actions were generated.")
    L.append("")
    L.append("## 7. Parse quality")
    L.append("")
    L.append(f"- JSONL lines read: {_fmt(stats.lines_total)}")
    L.append(f"- Lines skipped as malformed: {_fmt(stats.lines_skipped)}")
    if stats.errors:
        L.append(f"- First skipped reasons: {'; '.join(stats.errors[:3])}")
    L.append("")
    L.append("## 8. Model and limitations")
    L.append("")
    L.append("- Token counts marked `estimated` use "
             f"ceil(chars/{CHARS_PER_TOKEN}) when the transcript does not "
             "supply real counts; providers count differently.")
    L.append("- The billed-input model assumes no compaction occurred and "
             "bills every block once per subsequent turn; real sessions "
             "that compacted are billed less.")
    L.append("- Waste patterns are deterministic heuristics (shingle "
             "similarity, source-key repetition, size thresholds); each "
             "finding cites its evidence so a human can overrule it.")
    L.append("- Injection flags are review leads about untrusted text, "
             "never verdicts, and never followed.")
    L.append("- This bill is an offline analysis of one saved file: no "
             "network, no provider APIs, no API-accurate invoice.")
    L.append("")
    return "\n".join(L) + "\n"


def render_summary_json(path: str, fmt: str, events: list[Event],
                        stats: ParseStats, meter: Meter,
                        findings: list[Finding], plan: dict[str, Any],
                        redactor: Redactor) -> str:
    summary = {
        "schema": "ctxmeter/summary/1",
        "tool": "ctxmeter",
        "version": VERSION,
        "transcript": os.path.basename(path),
        "format": fmt,
        "events": len(events),
        "parse": {"lines": stats.lines_total, "skipped": stats.lines_skipped},
        "window": {"tokens": meter.effective_window,
                   "user_provided": meter.window is not None},
        "session_tokens": meter.total_tokens,
        "billed_input_model": meter.billed_input,
        "utilization": round(meter.utilization(), 4),
        "findings": [{
            "pattern": f.pattern,
            "severity": f.severity,
            "description": f.description,
            "event_ids": f.event_ids,
            "est_tokens_recovered": f.est_tokens_recovered,
            "action": f.action,
            "evidence": f.evidence,
        } for f in findings],
        "redactions": {"total": redactor.total,
                       "by_type": dict(sorted(redactor.counts.items()))},
        "plan": {
            "total_est_recovered": plan["total_est_recovered"],
            "actions": len(plan["actions"]),
        },
    }
    return json.dumps(summary, indent=2, sort_keys=True)


# ---------------------------------------------------------------------------
# selfcheck (offline engine invariants, used by CI)
# ---------------------------------------------------------------------------

def _forbidden_source_tokens() -> list[str]:
    # Built by concatenation so this engine's own source text never
    # contains the raw tokens it forbids (the scan reads its own file).
    return [
        "import " + "socket",
        "import " + "urllib",
        "import " + "requests",
        "sub" + "process",
        "os." + "system",
        "e" + "val(",
        "e" + "xec(",
        "__im" + "port__",
    ]


def _write_fixture(dirpath: str, lines: list[str]) -> str:
    fd = os.path.join(dirpath, "fixture.jsonl")
    with open(fd, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
    return fd


def selfcheck() -> int:
    """Run engine invariants offline. Returns process exit code."""
    import tempfile
    results: list[tuple[str, bool, str]] = []

    def check(name: str, fn: Callable[[], tuple[bool, str]]) -> None:
        try:
            ok, detail = fn()
        except Exception as exc:  # noqa: BLE001 - selfcheck must not crash
            ok, detail = False, f"raised {type(exc).__name__}: {exc}"
        results.append((name, ok, detail))

    def offline_source() -> tuple[bool, str]:
        with open(os.path.abspath(__file__), "r", encoding="utf-8") as fh:
            src = fh.read()
        hits = [t for t in _forbidden_source_tokens() if t in src]
        if hits:
            return False, f"forbidden tokens in source: {hits}"
        return True, "no network/exec facilities referenced"

    def redaction_corpus() -> tuple[bool, str]:
        r = Redactor()
        samples = [
            "token: ghp_16C7e42F292c6912E7710c838347Ae178B4a",
            "key AKIAIOSFODNN7EXAMPLE here",
            "Bearer abcdefghijklmnop123456",
            "password = hunter2hunter2hunter2X",
            "-----BEGIN RSA PRIVATE KEY-----",
        ]
        for s in samples:
            out = r.redact(s)
            if s in out:
                return False, f"leaked sample: {s[:18]}..."
        benign = ["the quick brown fox", "version 1.2.3 build 20260101"]
        for b in benign:
            if r.redact(b) != b:
                return False, f"false positive on: {b!r}"
        return True, f"{r.total} redactions, no benign hits"

    def luhn_gate() -> tuple[bool, str]:
        r = Redactor()
        valid = "4111 1111 1111 1111"
        invalid = "4111 1111 1111 1112"
        out_v = r.redact(valid)
        out_i = r.redact(invalid)
        if "REDACTED" not in out_v:
            return False, "valid card not redacted"
        if "REDACTED" in out_i:
            return False, "invalid card redacted (Luhn gate broken)"
        return True, "Luhn gate holds"

    def estimator() -> tuple[bool, str]:
        cases = [("", 0), ("abcd", 1), ("x" * 400, 100), ("ab", 1)]
        for text, want in cases:
            ev = Event(1, "user", "t", text, None)
            if ev.tokens != want:
                return False, f"estimate({len(text)} chars)={ev.tokens} want {want}"
        ev = Event(1, "user", "t", "y" * 99999, 77)
        if ev.tokens != 77:
            return False, "given tokens not honored"
        return True, "chars/4 estimator and given-count override hold"

    def turn_model() -> tuple[bool, str]:
        evs = [
            Event(1, "system", "system", "a" * 40, None),
            Event(2, "user", "conversation", "b" * 40, None),
            Event(3, "assistant", "conversation", "c" * 80, None),
            Event(4, "user", "conversation", "d" * 40, None),
            Event(5, "assistant", "conversation", "e" * 40, None),
        ]
        m = Meter(evs, None)
        if m.total_turns != 2:
            return False, f"turns={m.total_turns} want 2"
        want_carried_e3 = 20 * (2 - 1 + 1)  # 80 chars / 4 = 20 tokens, alive 2 turns
        if m.carried(evs[2]) != want_carried_e3:
            return False, (f"carried(E003)={m.carried(evs[2])} "
                          f"want {want_carried_e3}")
        want_billed = 10 * 2 + 10 * 2 + 20 * 2 + 10 * 1 + 10 * 1
        if m.billed_input != want_billed:
            return False, f"billed={m.billed_input} want {want_billed}"
        return True, "turn/carried arithmetic exact on hand-computed fixture"

    def determinism() -> tuple[bool, str]:
        evs = [
            Event(1, "user", "conversation", "read the config please", None),
            Event(2, "tool_use", "read_file", "{\"path\": \"app.py\"}", None),
            Event(3, "tool_result", "read_file", "def main():\n\n\n\n\n    pass", None),
            Event(4, "assistant", "conversation", "read the config please, done", None),
        ]
        m1 = Meter(evs, None)
        f1 = run_detectors(evs, m1, DEFAULT_KEEP_TOOLS,
                           DEFAULT_OVERSIZED_PCT, Redactor())
        p1 = json.dumps(build_plan(f1, m1), sort_keys=True)
        m2 = Meter(evs, None)
        f2 = run_detectors(evs, m2, DEFAULT_KEEP_TOOLS,
                           DEFAULT_OVERSIZED_PCT, Redactor())
        p2 = json.dumps(build_plan(f2, m2), sort_keys=True)
        if p1 != p2:
            return False, "two runs produced different plans"
        return True, "plan is deterministic for identical input"

    def malformed_skip() -> tuple[bool, str]:
        with tempfile.TemporaryDirectory() as tmp:
            lines = [
                json.dumps({"type": "user", "content": "hello"}),
                "not json at all {{{",
                json.dumps({"type": "assistant", "content": "hi"}),
                "[1, 2, 3]",
                json.dumps({"type": "user", "content": "again"}),
            ]
            fd = _write_fixture(tmp, lines)
            evs, stats, fmt = load_transcript(fd, "generic", False)
            if len(evs) != 3 or stats.lines_skipped != 2:
                return False, (f"events={len(evs)} skipped={stats.lines_skipped} "
                               f"want 3/2")
            return True, f"3 events kept, 2 malformed lines skipped (fmt={fmt})"

    def empty_transcript() -> tuple[bool, str]:
        with tempfile.TemporaryDirectory() as tmp:
            fd = _write_fixture(tmp, ["", ""])
            try:
                load_transcript(fd, "generic", False)
            except TranscriptError:
                return True, "empty transcript rejected cleanly"
            return False, "empty transcript accepted"

    def event_cap() -> tuple[bool, str]:
        saved = MAX_EVENTS
        globals()["MAX_EVENTS"] = 3
        try:
            with tempfile.TemporaryDirectory() as tmp:
                lines = [json.dumps({"type": "user", "content": f"m{i}"})
                         for i in range(4)]
                fd = _write_fixture(tmp, lines)
                try:
                    load_transcript(fd, "generic", False)
                except TranscriptError:
                    return True, "event cap enforced"
                return False, "cap not enforced"
        finally:
            globals()["MAX_EVENTS"] = saved

    def plan_only_writes() -> tuple[bool, str]:
        with tempfile.TemporaryDirectory() as tmp:
            lines = [
                json.dumps({"type": "system", "content": "you are helpful"}),
                json.dumps({"type": "user", "content": "read app.py"}),
                json.dumps({"type": "tool_use", "source": "read_file",
                            "content": "{\"path\": \"app.py\"}"}),
                json.dumps({"type": "tool_result", "source": "read_file",
                            "content": "x" * 2000}),
                json.dumps({"type": "assistant", "content": "done"}),
            ]
            fd = _write_fixture(tmp, lines)
            before = open(fd, "rb").read()
            out = os.path.join(tmp, "out")
            args = argparse.Namespace(
                transcript=fd, format="auto", window=200000,
                price_in=None, price_out=None, currency="$",
                out=out, keep_tools=DEFAULT_KEEP_TOOLS,
                oversized_pct=DEFAULT_OVERSIZED_PCT, strict=False,
                json_out=False, stamp="selfcheck")
            run_audit(args)
            after = open(fd, "rb").read()
            if before != after:
                return False, "transcript was modified"
            wrote = sorted(os.listdir(out))
            if wrote != ["plan.json", "report.md"]:
                return False, f"unexpected output set: {wrote}"
            return True, "transcript untouched; only report.md + plan.json written"

    def secret_never_in_outputs() -> tuple[bool, str]:
        with tempfile.TemporaryDirectory() as tmp:
            fake = "github_pat_" + "Q" * 40
            lines = [
                json.dumps({"type": "user", "content": "read the config"}),
                json.dumps({"type": "tool_use", "source": "read_file",
                            "content": "{\"path\": \"config.env\"}"}),
                # superseded result embedding a fake credential: an
                # actionable finding must cite it - but only redacted.
                json.dumps({"type": "tool_result", "source": "read_file",
                            "content": "token=" + fake + " region=eu"}),
                json.dumps({"type": "tool_use", "source": "read_file",
                            "content": "{\"path\": \"config.env\"}"}),
                json.dumps({"type": "tool_result", "source": "read_file",
                            "content": "token=rotated region=eu"}),
                json.dumps({"type": "assistant", "content":
                            "my key is " + fake}),
            ]
            fd = _write_fixture(tmp, lines)
            out = os.path.join(tmp, "out")
            args = argparse.Namespace(
                transcript=fd, format="auto", window=None,
                price_in=None, price_out=None, currency="$",
                out=out, keep_tools=DEFAULT_KEEP_TOOLS,
                oversized_pct=DEFAULT_OVERSIZED_PCT, strict=False,
                json_out=True, stamp="selfcheck")
            run_audit(args)
            for name in ("report.md", "plan.json"):
                blob = open(os.path.join(out, name), "r",
                            encoding="utf-8").read()
                if fake in blob:
                    return False, f"secret leaked into {name}"
                if "REDACTED:github_token" not in blob:
                    return False, (f"{name} missing redaction markers - "
                                  f"evidence was not surfaced or not "
                                  f"redacted")
            return True, ("fake PAT absent from report.md and plan.json; "
                          "markers present in both")

    def eids_sequential() -> tuple[bool, str]:
        with tempfile.TemporaryDirectory() as tmp:
            lines = [json.dumps({"type": "user", "content": f"m{i}"})
                     for i in range(5)]
            fd = _write_fixture(tmp, lines)
            evs, _, _ = load_transcript(fd, "generic", False)
            want = [f"E{i:03d}" for i in range(1, 6)]
            if [e.eid for e in evs] != want:
                return False, "eids not sequential"
            return True, "event ids are sequential"

    for name, fn in (
        ("offline-source-scan", offline_source),
        ("redaction-corpus", redaction_corpus),
        ("luhn-gate", luhn_gate),
        ("token-estimator", estimator),
        ("turn-carried-model", turn_model),
        ("determinism", determinism),
        ("malformed-line-skip", malformed_skip),
        ("empty-transcript-rejected", empty_transcript),
        ("event-cap-enforced", event_cap),
        ("plan-only-writes", plan_only_writes),
        ("secrets-redacted-in-outputs", secret_never_in_outputs),
        ("sequential-event-ids", eids_sequential),
    ):
        check(name, fn)

    print(f"ctxmeter selfcheck - {len(results)} invariants")
    failed = 0
    for name, ok, detail in results:
        mark = "PASS" if ok else "FAIL"
        if not ok:
            failed += 1
        print(f"  [{mark}] {name}: {detail}")
    print(f"{'ALL OK' if failed == 0 else str(failed) + ' FAILED'}")
    return 0 if failed == 0 else 1


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def run_audit(args: argparse.Namespace) -> dict[str, Any]:
    """Execute one audit. Raises TranscriptError on bad input."""
    if args.window is not None and args.window <= 0:
        raise TranscriptError("--window must be a positive token count")
    if args.oversized_pct <= 0:
        raise TranscriptError("--oversized-pct must be positive")
    if args.keep_tools < 0:
        raise TranscriptError("--keep-tools must be zero or more")
    events, stats, fmt = load_transcript(
        args.transcript, args.format, args.strict)
    meter = Meter(events, args.window)
    redactor = Redactor()
    findings = run_detectors(events, meter, args.keep_tools,
                            args.oversized_pct, redactor)
    plan = build_plan(findings, meter)

    out_dir = os.path.abspath(args.out)
    if os.path.exists(out_dir) and not os.path.isdir(out_dir):
        raise TranscriptError(f"output path exists and is not a directory: "
                              f"{out_dir}")
    os.makedirs(out_dir, exist_ok=True)

    # The bill: render, redact (counts now known), fill the redaction
    # table, then redact again - idempotent, but never skipped.
    body = render_report(args.transcript, fmt, events, stats, meter,
                         findings, plan, args)
    body = redactor.redact(body)
    if redactor.total == 0:
        table = ("No secrets or PII were detected while rendering this "
                 "bill. Absence of markers is not proof of absence.")
    else:
        rows = ["| Kind | Count |", "|---|---:|"]
        for kind in sorted(redactor.counts):
            rows.append(f"| {kind} | {redactor.counts[kind]} |")
        rows.append(f"| **total** | **{redactor.total}** |")
        table = "\n".join(rows)
    report = redactor.redact(body.replace(REDACTION_PLACEHOLDER, table))

    plan_text = json.dumps(plan, indent=2, sort_keys=True)
    plan_text = redactor.redact(plan_text)

    with open(os.path.join(out_dir, "report.md"), "w",
              encoding="utf-8") as fh:
        fh.write(report)
    with open(os.path.join(out_dir, "plan.json"), "w",
              encoding="utf-8") as fh:
        fh.write(plan_text)

    if args.json_out:
        summary = render_summary_json(args.transcript, fmt, events, stats,
                                      meter, findings, plan, redactor)
        print(redactor.redact(summary))
    else:
        top_patterns: dict[str, int] = {}
        for f in findings:
            if f.action != "review":
                top_patterns[f.pattern] = top_patterns.get(f.pattern, 0) + 1
        if top_patterns:
            tally = ", ".join(f"{k}x{v}" for k, v in sorted(top_patterns.items()))
        else:
            tally = "none"
        print(f"Context bill written to {os.path.join(out_dir, 'report.md')}")
        print(f"  events: {len(events)}  session tokens: "
              f"{meter.total_tokens:,}  "
              f"({meter.utilization() * 100:.1f}% of "
              f"{meter.effective_window:,} window)")
        print(f"  findings: {len(findings)} ({tally})")
        print(f"  plan-only pruning: est. "
              f"{plan['total_est_recovered']:,} tokens recoverable "
              f"(see plan.json - advisory, never auto-applied)")
        if stats.lines_skipped:
            print(f"  parse: {stats.lines_skipped} malformed lines skipped "
                  f"(use --strict to reject)")
    return {"findings": findings, "meter": meter, "plan": plan}


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="ctxmeter",
        description=("Meter a saved agent-session transcript: where the "
                     "context budget went, what is waste, what it costs, "
                     "and a plan-only pruning plan. Offline, zero deps."))
    p.add_argument("--version", action="version",
                   version=f"ctxmeter {VERSION}")
    sub = p.add_subparsers(dest="cmd", required=True)

    a = sub.add_parser("audit", help="audit one transcript file")
    a.add_argument("--transcript", required=True,
                   help="path to transcript (JSONL or JSON)")
    a.add_argument("--format", default="auto",
                   choices=["auto", "generic", "anthropic", "chat"],
                   help="transcript format (default: auto-detect)")
    a.add_argument("--window", type=int, default=None,
                   help="context window size in tokens (default: infer "
                        "from session peak)")
    a.add_argument("--price-in", type=float, default=None,
                   help="input price per 1M tokens for a cost line")
    a.add_argument("--price-out", type=float, default=None,
                   help="output price per 1M tokens (reserved; bill is "
                        "input-model based)")
    a.add_argument("--currency", default="$", help="cost line currency symbol")
    a.add_argument("--out", default="ctxmeter-report",
                   help="output directory (default: ctxmeter-report)")
    a.add_argument("--keep-tools", type=int, default=DEFAULT_KEEP_TOOLS,
                   help="keep the last N tool results live (default: 3)")
    a.add_argument("--oversized-pct", type=float,
                   default=DEFAULT_OVERSIZED_PCT,
                   help="event size %% of window flagged as oversized "
                        "(default: 5)")
    a.add_argument("--strict", action="store_true",
                   help="reject malformed lines instead of skipping them")
    a.add_argument("--json", dest="json_out", action="store_true",
                   help="also print a machine-readable summary")
    a.add_argument("--stamp", default=None,
                   help="free-form label for reproducible bills (no "
                        "wall-clock time is embedded by default)")
    a.set_defaults(func=run_audit)

    s = sub.add_parser("selfcheck", help="run engine invariants offline")
    return p


def main(argv: Optional[list[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.cmd == "selfcheck":
            return selfcheck()
        args.func(args)
        return 0
    except TranscriptError as exc:
        red = Redactor()
        print(f"ctxmeter: error: {red.redact(str(exc))}", file=sys.stderr)
        return 2
    except BrokenPipeError:
        return 0


if __name__ == "__main__":
    sys.exit(main())
