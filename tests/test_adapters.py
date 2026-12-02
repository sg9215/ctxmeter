"""Adapter tests: formats, malformed input, unexpected types, bounds."""

import json
import os

from util import TmpDir, engine


class TestGenericAdapter(TmpDir):

    def test_basic_generic(self):
        cm = engine()
        fd = self.write_lines("t.jsonl", [
            {"type": "system", "content": "be helpful"},
            {"type": "user", "content": "hi"},
            {"type": "tool_use", "source": "read_file",
             "content": '{"path": "a.py"}'},
            {"type": "tool_result", "source": "read_file", "content": "ok"},
        ])
        evs, stats, fmt = cm.load_transcript(fd, "auto", False)
        self.assertEqual(fmt, "generic")
        self.assertEqual(len(evs), 4)
        self.assertEqual([e.etype for e in evs],
                         ["system", "user", "tool_use", "tool_result"])
        self.assertEqual(evs[2].source, "read_file")
        self.assertEqual(evs[0].eid, "E001")

    def test_generic_unknown_type_defaults_other(self):
        cm = engine()
        fd = self.write_lines("t.jsonl", [{"type": "surprise", "content": "x"}])
        evs, _, _ = cm.load_transcript(fd, "generic", False)
        self.assertEqual(evs[0].etype, "other")

    def test_generic_missing_source_becomes_unknown(self):
        cm = engine()
        fd = self.write_lines("t.jsonl", [{"type": "user", "content": "x"}])
        evs, _, _ = cm.load_transcript(fd, "generic", False)
        self.assertEqual(evs[0].source, "unknown")

    def test_generic_non_string_content_int(self):
        cm = engine()
        fd = self.write_lines("t.jsonl", [{"type": "user", "content": 42}])
        evs, _, _ = cm.load_transcript(fd, "generic", False)
        self.assertEqual(evs[0].content, "42")

    def test_generic_content_list_of_blocks(self):
        cm = engine()
        fd = self.write_lines("t.jsonl", [
            {"type": "assistant",
             "content": [{"type": "text", "text": "hello"},
                         {"type": "text", "text": "world"}]}])
        evs, _, _ = cm.load_transcript(fd, "generic", False)
        self.assertEqual(evs[0].content, "hello\nworld")

    def test_generic_content_dict(self):
        cm = engine()
        fd = self.write_lines("t.jsonl", [
            {"type": "tool_result", "source": "api", "content":
             {"status": 200}}])
        evs, _, _ = cm.load_transcript(fd, "generic", False)
        self.assertIn("status", evs[0].content)

    def test_generic_none_content(self):
        cm = engine()
        fd = self.write_lines("t.jsonl", [{"type": "user", "content": None}])
        evs, _, _ = cm.load_transcript(fd, "generic", False)
        self.assertEqual(evs[0].content, "")
        self.assertEqual(evs[0].tokens, 0)

    def test_tokens_given_overrides_estimate(self):
        cm = engine()
        fd = self.write_lines("t.jsonl", [
            {"type": "user", "content": "x" * 400, "tokens": 99}])
        evs, _, _ = cm.load_transcript(fd, "generic", False)
        self.assertEqual(evs[0].tokens, 99)

    def test_tokens_negative_rejected_to_estimate(self):
        cm = engine()
        fd = self.write_lines("t.jsonl", [
            {"type": "user", "content": "x" * 400, "tokens": -5}])
        evs, _, _ = cm.load_transcript(fd, "generic", False)
        self.assertEqual(evs[0].tokens, 100)

    def test_tokens_bool_rejected(self):
        cm = engine()
        fd = self.write_lines("t.jsonl", [
            {"type": "user", "content": "x" * 400, "tokens": True}])
        evs, _, _ = cm.load_transcript(fd, "generic", False)
        self.assertEqual(evs[0].tokens, 100)

    def test_tokens_absurd_value_rejected(self):
        cm = engine()
        fd = self.write_lines("t.jsonl", [
            {"type": "user", "content": "x" * 400, "tokens": 10 ** 12}])
        evs, _, _ = cm.load_transcript(fd, "generic", False)
        self.assertEqual(evs[0].tokens, 100)


class TestMalformedInput(TmpDir):

    def test_malformed_lines_skipped_and_counted(self):
        cm = engine()
        fd = self.write_lines("t.jsonl", [
            {"type": "user", "content": "ok1"},
            "not json {",
            {"type": "user", "content": "ok2"},
            "[1,2,3]",
            {"type": "user", "content": "ok3"},
        ])
        evs, stats, _ = cm.load_transcript(fd, "generic", False)
        self.assertEqual(len(evs), 3)
        self.assertEqual(stats.lines_skipped, 2)
        self.assertTrue(stats.errors)

    def test_strict_rejects_malformed(self):
        cm = engine()
        fd = self.write_lines("t.jsonl", [
            {"type": "user", "content": "ok"},
            "garbage {{{",
        ])
        with self.assertRaises(cm.TranscriptError):
            cm.load_transcript(fd, "generic", True)

    def test_strict_rejects_non_object_line(self):
        cm = engine()
        fd = self.write_lines("t.jsonl", ["[1, 2]"])
        with self.assertRaises(cm.TranscriptError):
            cm.load_transcript(fd, "generic", True)

    def test_nan_and_infinity_rejected(self):
        cm = engine()
        fd = self.write("t.jsonl",
                        '{"type": "user", "tokens": NaN}\n'
                        '{"type": "user", "content": "ok"}\n'
                        '{"type": "user", "tokens": Infinity}\n')
        evs, stats, _ = cm.load_transcript(fd, "generic", False)
        self.assertEqual(len(evs), 1)
        self.assertEqual(stats.lines_skipped, 2)

    def test_bom_and_crlf_tolerated(self):
        cm = engine()
        fd = self.write_bytes(
            "t.jsonl",
            ('\ufeff{"type": "user", "content": "a"}\r\n'
             '\ufeff{"type": "user", "content": "b"}\r\n').encode("utf-8"))
        evs, _, _ = cm.load_transcript(fd, "generic", False)
        self.assertEqual(len(evs), 2)

    def test_blank_lines_ignored(self):
        cm = engine()
        fd = self.write("t.jsonl", "\n\n" +
                        json.dumps({"type": "user", "content": "x"}) + "\n\n")
        evs, stats, _ = cm.load_transcript(fd, "generic", False)
        self.assertEqual(len(evs), 1)
        self.assertEqual(stats.lines_skipped, 0)

    def test_empty_file_rejected(self):
        cm = engine()
        fd = self.write("t.jsonl", "")
        with self.assertRaises(cm.TranscriptError):
            cm.load_transcript(fd, "generic", False)

    def test_whitespace_only_file_rejected(self):
        cm = engine()
        fd = self.write("t.jsonl", "   \n  \n")
        with self.assertRaises(cm.TranscriptError):
            cm.load_transcript(fd, "generic", False)

    def test_all_malformed_rejected_no_events(self):
        cm = engine()
        fd = self.write_lines("t.jsonl", ["nope{", "still nope"])
        with self.assertRaises(cm.TranscriptError):
            cm.load_transcript(fd, "generic", False)

    def test_missing_file_rejected(self):
        cm = engine()
        with self.assertRaises(cm.TranscriptError):
            cm.load_transcript(os.path.join(self.dir, "ghost.jsonl"),
                               "generic", False)

    def test_directory_rejected(self):
        cm = engine()
        with self.assertRaises(cm.TranscriptError):
            cm.load_transcript(self.dir, "generic", False)

    def test_binary_garbage(self):
        cm = engine()
        fd = os.path.join(self.dir, "bin.jsonl")
        with open(fd, "wb") as fh:
            fh.write(bytes(range(0, 256)) * 4)
        with self.assertRaises(cm.TranscriptError):
            cm.load_transcript(fd, "generic", False)


class TestChatAdapter(TmpDir):

    def test_chat_basic(self):
        cm = engine()
        fd = self.write_lines("t.jsonl", [
            {"role": "system", "content": "sys"},
            {"role": "user", "content": "hi"},
            {"role": "assistant", "content": "hello"},
            {"role": "tool", "name": "grep", "content": "match: 3"},
        ])
        evs, _, fmt = cm.load_transcript(fd, "auto", False)
        self.assertEqual(fmt, "chat")
        self.assertEqual([e.etype for e in evs],
                         ["system", "user", "assistant", "tool_result"])
        self.assertEqual(evs[3].source, "grep")

    def test_chat_tool_calls_become_tool_use(self):
        cm = engine()
        fd = self.write_lines("t.jsonl", [
            {"role": "user", "content": "run it"},
            {"role": "assistant", "content": "",
             "tool_calls": [{"function": {"name": "bash",
                                          "arguments": "ls -la"}}]},
            {"role": "assistant", "content": "done"},
        ])
        evs, _, _ = cm.load_transcript(fd, "chat", False)
        types = [e.etype for e in evs]
        self.assertIn("tool_use", types)
        tool_use = [e for e in evs if e.etype == "tool_use"][0]
        self.assertEqual(tool_use.source, "bash")

    def test_chat_missing_role_skipped(self):
        cm = engine()
        fd = self.write_lines("t.jsonl", [
            {"content": "no role"},
            {"role": "user", "content": "ok"},
        ])
        evs, stats, _ = cm.load_transcript(fd, "chat", False)
        self.assertEqual(len(evs), 1)
        self.assertEqual(stats.lines_skipped, 1)

    def test_chat_content_parts_list(self):
        cm = engine()
        fd = self.write_lines("t.jsonl", [
            {"role": "user",
             "content": [{"type": "text", "text": "part"}]}])
        evs, _, _ = cm.load_transcript(fd, "chat", False)
        self.assertEqual(evs[0].content, "part")


class TestAnthropicAdapter(TmpDir):

    def test_anthropic_body_with_messages(self):
        cm = engine()
        body = {
            "system": "be terse",
            "messages": [
                {"role": "user", "content": "read a.py"},
                {"role": "assistant", "content": [
                    {"type": "text", "text": "reading"},
                    {"type": "tool_use", "id": "t1", "name": "read_file",
                     "input": {"path": "a.py"}}]},
                {"role": "user", "content": [
                    {"type": "tool_result", "tool_use_id": "t1",
                     "content": "print('hi')"}]},
            ],
        }
        fd = self.write("t.json", json.dumps(body))
        evs, _, fmt = cm.load_transcript(fd, "auto", False)
        self.assertEqual(fmt, "anthropic")
        self.assertEqual([e.etype for e in evs],
                         ["system", "user", "assistant", "tool_use",
                          "tool_result"])
        self.assertEqual(evs[3].source, "read_file")
        self.assertEqual(evs[4].source, "read_file")
        self.assertEqual(evs[4].content, "print('hi')")

    def test_anthropic_string_content(self):
        cm = engine()
        fd = self.write("t.json", json.dumps(
            {"messages": [{"role": "user", "content": "plain"}]}))
        evs, _, _ = cm.load_transcript(fd, "anthropic", False)
        self.assertEqual(evs[0].etype, "user")
        self.assertEqual(evs[0].content, "plain")

    def test_anthropic_jsonl_of_bodies(self):
        cm = engine()
        fd = self.write_lines("t.jsonl", [
            {"messages": [{"role": "user", "content": "one"}]},
            {"messages": [{"role": "user", "content": "two"}]},
        ])
        evs, _, fmt = cm.load_transcript(fd, "auto", False)
        self.assertEqual(fmt, "anthropic")
        self.assertEqual(len(evs), 2)

    def test_anthropic_bare_list(self):
        cm = engine()
        fd = self.write("t.json", json.dumps(
            [{"role": "user", "content": "a"},
             {"role": "assistant", "content": "b"}]))
        evs, _, _ = cm.load_transcript(fd, "anthropic", False)
        self.assertEqual(len(evs), 2)

    def test_anthropic_tool_result_list_content(self):
        cm = engine()
        fd = self.write("t.json", json.dumps({"messages": [
            {"role": "user", "content": [
                {"type": "tool_result", "tool_use_id": "z",
                 "content": [{"type": "text", "text": "nested"}]}]}]}))
        evs, _, _ = cm.load_transcript(fd, "anthropic", False)
        self.assertEqual(evs[0].content, "nested")

    def test_anthropic_malformed_line_skipped(self):
        cm = engine()
        fd = self.write_lines("t.jsonl", [
            {"messages": [{"role": "user", "content": "ok"}]},
            "broken {{{",
        ])
        evs, stats, _ = cm.load_transcript(fd, "anthropic", False)
        self.assertEqual(len(evs), 1)
        self.assertEqual(stats.lines_skipped, 1)

    def test_anthropic_bad_messages_type_rejected(self):
        cm = engine()
        fd = self.write("t.json", json.dumps({"messages": "nope"}))
        with self.assertRaises(cm.TranscriptError):
            cm.load_transcript(fd, "anthropic", False)


class TestFormatDetection(TmpDir):

    def test_detect_generic(self):
        cm = engine()
        fd = self.write_lines("t.jsonl", [{"type": "user", "content": "x"}])
        self.assertEqual(cm.detect_format(fd, "auto"), "generic")

    def test_detect_chat(self):
        cm = engine()
        fd = self.write_lines("t.jsonl", [{"role": "user", "content": "x"}])
        self.assertEqual(cm.detect_format(fd, "auto"), "chat")

    def test_detect_anthropic(self):
        cm = engine()
        fd = self.write_lines("t.jsonl", [{"messages": []}])
        self.assertEqual(cm.detect_format(fd, "auto"), "anthropic")

    def test_forced_format_respected(self):
        cm = engine()
        fd = self.write_lines("t.jsonl", [{"role": "user", "content": "x"}])
        self.assertEqual(cm.detect_format(fd, "chat"), "chat")

    def test_empty_file_defaults_generic(self):
        cm = engine()
        fd = self.write("t.jsonl", "")
        self.assertEqual(cm.detect_format(fd, "auto"), "generic")


if __name__ == "__main__":
    unittest.main()
