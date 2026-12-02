"""Plan and report rendering tests: schema, determinism, sections."""

import argparse
import json
import os

from util import TmpDir, engine


class TestPlan(TmpDir):

    def plan_for(self, events, window=None):
        cm = engine()
        m = cm.Meter(events, window)
        f = cm.run_detectors(events, m, cm.DEFAULT_KEEP_TOOLS,
                             cm.DEFAULT_OVERSIZED_PCT, cm.Redactor())
        return cm.build_plan(f, m)

    def test_plan_schema_and_fields(self):
        cm = engine()
        evs = [cm.Event(1, "user", "c", "go", None),
               cm.Event(2, "tool_result", "read_file", "x" * 400, None),
               cm.Event(3, "tool_result", "read_file", "y" * 400, None),
               cm.Event(4, "tool_result", "read_file", "z" * 400, None),
               cm.Event(5, "tool_result", "read_file", "w" * 400, None)]
        plan = self.plan_for(evs)
        self.assertEqual(plan["schema"], "ctxmeter/plan/1")
        self.assertIn("advisory", plan)
        self.assertTrue(plan["actions"])
        for a in plan["actions"]:
            self.assertIn(a["action"], ("clear", "compact", "deduplicate"))
            self.assertTrue(a["event_ids"])
            self.assertIsInstance(a["est_tokens_recovered"], int)
            self.assertTrue(a["risk_note"])

    def test_plan_excludes_review_actions(self):
        cm = engine()
        evs = [cm.Event(1, "assistant", "c", "ghp_" + "D" * 36, None)]
        plan = self.plan_for(evs)
        self.assertEqual(plan["actions"], [])

    def test_plan_priorities_sequential(self):
        cm = engine()
        evs = [cm.Event(i + 1, "tool_result", f"t{i}", "r" * 400, None)
               for i in range(6)]
        evs.insert(0, cm.Event(1, "user", "c", "go", None))
        for i, e in enumerate(evs, 1):
            e.order = i
        plan = self.plan_for(evs)
        prios = [a["priority"] for a in plan["actions"]]
        self.assertEqual(prios, list(range(1, len(prios) + 1)))

    def test_plan_json_serializable(self):
        cm = engine()
        evs = [cm.Event(1, "user", "c", "go", None),
               cm.Event(2, "tool_result", "t", "x" * 400, None)]
        json.dumps(self.plan_for(evs))


class TestReport(TmpDir):

    def audit_events(self, cm, lines):
        fd = self.write_lines("t.jsonl", lines)
        return self.audit(fd)

    def test_report_sections_present(self):
        cm = engine()
        report, plan = self.audit_events(cm, [
            {"type": "user", "content": "read config"},
            {"type": "tool_use", "source": "read_file",
             "content": '{"path": "c"}'},
            {"type": "tool_result", "source": "read_file",
             "content": "x" * 4000},
        ])
        for section in ("# Context Utility Bill", "## 1. Bill at a glance",
                        "## 2. Top consumers", "## 3. Waste findings",
                        "## 4. Untrusted-content flags",
                        "## 5. Redactions applied",
                        "## 6. Pruning plan digest", "## 7. Parse quality",
                        "## 8. Model and limitations"):
            self.assertIn(section, report)

    def test_report_placeholder_replaced(self):
        cm = engine()
        report, _ = self.audit_events(cm, [
            {"type": "user", "content": "hi"}])
        self.assertNotIn("<!--ctxmeter:redaction-table-->", report)

    def test_report_no_wallclock(self):
        cm = engine()
        report, _ = self.audit_events(cm, [
            {"type": "user", "content": "hi"}])
        self.assertNotIn("20:2", report)  # no wall-clock HH:MM
        self.assertNotIn("T00:", report)

    def test_report_stable_across_runs(self):
        cm = engine()
        lines = [
            {"type": "system", "content": "be brief"},
            {"type": "user", "content": "read config"},
            {"type": "tool_use", "source": "read_file",
             "content": '{"path": "c"}'},
            {"type": "tool_result", "source": "read_file",
             "content": "x" * 4000},
            {"type": "assistant", "content": "done reading the config now"},
        ]
        r1, p1 = self.audit_events(cm, lines)
        r2, p2 = self.audit_events(cm, lines)
        self.assertEqual(r1, r2)
        self.assertEqual(json.dumps(p1, sort_keys=True),
                         json.dumps(p2, sort_keys=True))

    def test_report_contains_stamp_when_given(self):
        cm = engine()
        fd = self.write_lines("t.jsonl", [{"type": "user", "content": "hi"}])
        out = self.dir
        cm.run_audit(argparse.Namespace(
            transcript=fd, format="auto", window=None, price_in=None,
            price_out=None, currency="$", out=os.path.join(out, "o1"),
            keep_tools=3, oversized_pct=5.0, strict=False, json_out=False,
            stamp="release-verify"))
        report = open(os.path.join(out, "o1", "report.md")).read()
        self.assertIn("release-verify", report)

    def test_price_line_included_when_given(self):
        cm = engine()
        fd = self.write_lines("t.jsonl", [
            {"type": "user", "content": "x" * 400}])
        out = os.path.join(self.dir, "o2")
        cm.run_audit(argparse.Namespace(
            transcript=fd, format="auto", window=None, price_in=3.0,
            price_out=None, currency="EUR ", out=out, keep_tools=3,
            oversized_pct=5.0, strict=False, json_out=False, stamp=None))
        report = open(os.path.join(out, "report.md")).read()
        self.assertIn("EUR 3/1M", report)

    def test_empty_findings_report(self):
        cm = engine()
        report, _ = self.audit_events(cm, [
            {"type": "user", "content": "just asking a question"}])
        self.assertIn("No waste patterns detected", report)
        self.assertIn("No pruning actions were generated", report)


if __name__ == "__main__":
    unittest.main()
