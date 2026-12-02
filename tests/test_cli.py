"""CLI behavior tests: subcommands, exit codes, options, errors."""

import json
import os

from util import TmpDir, run_cli


class TestCliBasics(TmpDir):

    def transcript(self):
        return self.write_lines("t.jsonl", [
            {"type": "user", "content": "read config"},
            {"type": "tool_use", "source": "read_file",
             "content": '{"path": "c"}'},
            {"type": "tool_result", "source": "read_file", "content": "x" * 900},
            {"type": "tool_use", "source": "read_file",
             "content": '{"path": "c"}'},
            {"type": "tool_result", "source": "read_file", "content": "y" * 900},
            {"type": "assistant", "content": "done reading config"},
        ])

    def test_audit_success_exit_zero(self):
        fd = self.transcript()
        res = run_cli("audit", "--transcript", fd,
                      "--out", os.path.join(self.dir, "o"))
        self.assertEqual(res.returncode, 0)
        self.assertIn("Context bill written", res.stdout)
        self.assertIn("DUPLICATE_FETCH", res.stdout)

    def test_selfcheck_exit_zero(self):
        res = run_cli("selfcheck")
        self.assertEqual(res.returncode, 0)
        self.assertIn("ALL OK", res.stdout)

    def test_version(self):
        res = run_cli("--version")
        self.assertEqual(res.returncode, 0)
        self.assertIn("ctxmeter", res.stdout)

    def test_no_subcommand_usage_error(self):
        res = run_cli()
        self.assertEqual(res.returncode, 2)

    def test_unknown_subcommand_usage_error(self):
        res = run_cli("frobnicate")
        self.assertEqual(res.returncode, 2)

    def test_missing_transcript_exit_two(self):
        res = run_cli("audit", "--transcript",
                      os.path.join(self.dir, "ghost.jsonl"),
                      "--out", os.path.join(self.dir, "o"))
        self.assertEqual(res.returncode, 2)
        self.assertIn("error", res.stderr)

    def test_directory_as_transcript_exit_two(self):
        res = run_cli("audit", "--transcript", self.dir,
                      "--out", os.path.join(self.dir, "o"))
        self.assertEqual(res.returncode, 2)

    def test_strict_mode_rejects_bad_file(self):
        fd = self.write_lines("t.jsonl", [
            {"type": "user", "content": "ok"}, "not json"])
        res = run_cli("audit", "--transcript", fd, "--strict",
                      "--out", os.path.join(self.dir, "o"))
        self.assertEqual(res.returncode, 2)

    def test_lax_mode_reports_skips(self):
        fd = self.write_lines("t.jsonl", [
            {"type": "user", "content": "ok"}, "not json"])
        res = run_cli("audit", "--transcript", fd,
                      "--out", os.path.join(self.dir, "o"))
        self.assertEqual(res.returncode, 0)
        self.assertIn("malformed lines skipped", res.stdout)


class TestCliOptions(TmpDir):

    def test_window_reported(self):
        fd = self.write_lines("t.jsonl", [
            {"type": "user", "content": "hello there friend"}])
        out = os.path.join(self.dir, "o")
        res = run_cli("audit", "--transcript", fd, "--window", "50000",
                      "--out", out)
        self.assertEqual(res.returncode, 0)
        report = open(os.path.join(out, "report.md")).read()
        self.assertIn("50,000", report)
        self.assertIn("user-provided", report)

    def test_default_window_labelled_assumed(self):
        fd = self.write_lines("t.jsonl", [
            {"type": "user", "content": "hello there friend"}])
        out = os.path.join(self.dir, "o")
        run_cli("audit", "--transcript", fd, "--out", out)
        report = open(os.path.join(out, "report.md")).read()
        self.assertIn("assumed default", report)

    def test_price_produces_cost_line(self):
        fd = self.write_lines("t.jsonl", [
            {"type": "user", "content": "x" * 4000}])
        out = os.path.join(self.dir, "o")
        run_cli("audit", "--transcript", fd, "--price-in", "3",
                "--out", out)
        report = open(os.path.join(out, "report.md")).read()
        self.assertIn("$3/1M", report)

    def test_keep_tools_zero_finds_all_clearable(self):
        lines = [{"type": "user", "content": "go"}]
        lines += [{"type": "tool_result", "source": f"t{i}",
                   "content": "r" * 400} for i in range(4)]
        fd = self.write_lines("t.jsonl", lines)
        out = os.path.join(self.dir, "o")
        run_cli("audit", "--transcript", fd, "--keep-tools", "0", "--out", out)
        plan = json.loads(open(os.path.join(out, "plan.json")).read())
        self.assertTrue(any(a["pattern"] == "TOOL_RESULT_RETENTION"
                            for a in plan["actions"]))

    def test_oversized_pct_tunable(self):
        fd = self.write_lines("t.jsonl", [
            {"type": "user", "content": "x"},
            {"type": "tool_result", "source": "d", "content": "z" * 40000}])
        out_strict = os.path.join(self.dir, "strict")
        out_loose = os.path.join(self.dir, "loose")
        run_cli("audit", "--transcript", fd, "--oversized-pct", "1",
                "--out", out_strict)
        run_cli("audit", "--transcript", fd, "--oversized-pct", "50",
                "--out", out_loose)
        plan_s = json.loads(open(os.path.join(out_strict,
                                              "plan.json")).read())
        plan_l = json.loads(open(os.path.join(out_loose,
                                              "plan.json")).read())
        self.assertTrue(any(a["pattern"] == "OVERSIZED_EVENT"
                            for a in plan_s["actions"]))
        self.assertFalse(any(a["pattern"] == "OVERSIZED_EVENT"
                             for a in plan_l["actions"]))

    def test_json_stdout_and_files_both_written(self):
        fd = self.write_lines("t.jsonl", [
            {"type": "user", "content": "hello there friend"}])
        out = os.path.join(self.dir, "o")
        res = run_cli("audit", "--transcript", fd, "--out", out, "--json")
        data = json.loads(res.stdout)
        self.assertEqual(data["schema"], "ctxmeter/summary/1")
        self.assertEqual(sorted(os.listdir(out)), ["plan.json", "report.md"])

    def test_forced_format_generic(self):
        fd = self.write_lines("t.jsonl", [
            {"role": "user", "content": "chat-shaped line"}])
        out = os.path.join(self.dir, "o")
        res = run_cli("audit", "--transcript", fd, "--format", "generic",
                      "--out", out)
        # forced generic parse of a chat line: no 'role' key -> unknown
        # type, still parsed as one event rather than crashing
        self.assertEqual(res.returncode, 0)

    def test_nonpositive_window_rejected(self):
        fd = self.write_lines("t.jsonl", [{"type": "user", "content": "x"}])
        for bad in ("0", "-5"):
            with self.subTest(window=bad):
                res = run_cli("audit", "--transcript", fd,
                              "--window", bad,
                              "--out", os.path.join(self.dir, f"o{bad}"))
                self.assertEqual(res.returncode, 2)

    def test_nonpositive_oversized_pct_rejected(self):
        fd = self.write_lines("t.jsonl", [{"type": "user", "content": "x"}])
        res = run_cli("audit", "--transcript", fd, "--oversized-pct", "0",
                      "--out", os.path.join(self.dir, "o"))
        self.assertEqual(res.returncode, 2)

    def test_negative_keep_tools_rejected(self):
        fd = self.write_lines("t.jsonl", [{"type": "user", "content": "x"}])
        res = run_cli("audit", "--transcript", fd, "--keep-tools", "-1",
                      "--out", os.path.join(self.dir, "o"))
        self.assertEqual(res.returncode, 2)


if __name__ == "__main__":
    unittest.main()
