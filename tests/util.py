"""Shared helpers for the ctxmeter test suite. Offline, no network."""

import json
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ENGINE = os.path.join(ROOT, "ctxmeter.py")
sys.path.insert(0, ROOT)

import ctxmeter  # noqa: E402


def engine() -> "type[ctxmeter]":
    return ctxmeter


def make_args(transcript, out, **kw):
    import argparse
    return argparse.Namespace(
        transcript=transcript, format=kw.get("format", "auto"),
        window=kw.get("window", 200_000),
        price_in=kw.get("price_in"), price_out=None,
        currency=kw.get("currency", "$"),
        out=out, keep_tools=kw.get("keep_tools", 3),
        oversized_pct=kw.get("oversized_pct", 5.0),
        strict=kw.get("strict", False),
        json_out=kw.get("json_out", False),
        stamp=kw.get("stamp", "test"))


class TmpDir(unittest.TestCase):
    """Base class giving each test an isolated temp directory."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name
        self.addCleanup(self.tmp.cleanup)

    def write(self, name, text):
        fd = os.path.join(self.dir, name)
        with open(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        return fd

    def write_bytes(self, name, blob):
        fd = os.path.join(self.dir, name)
        with open(fd, "wb") as fh:
            fh.write(blob)
        return fd

    def write_lines(self, name, objs):
        return self.write(name, "\n".join(
            o if isinstance(o, str) else json.dumps(o) for o in objs) + "\n")

    def audit(self, transcript, **kw):
        out = kw.pop("out", os.path.join(self.dir, "out"))
        ctxmeter.run_audit(make_args(transcript, out, **kw))
        report = open(os.path.join(out, "report.md"),
                      encoding="utf-8").read()
        plan = json.loads(open(os.path.join(out, "plan.json"),
                               encoding="utf-8").read())
        return report, plan


def run_cli(*argv, cwd=None):
    return subprocess.run(
        [sys.executable, ENGINE, *argv],
        capture_output=True, text=True, cwd=cwd or ROOT, timeout=60)
