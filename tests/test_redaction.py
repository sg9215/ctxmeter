"""Redaction engine tests: coverage, gates, ordering, idempotence."""

import unittest

from util import TmpDir, engine


class TestRedactionPatterns(TmpDir):

    def test_github_pat(self):
        r = engine().Redactor()
        out = r.redact("leak: github_pat_11ABCD" + "x" * 30)
        self.assertNotIn("github_pat_11ABCD", out)
        self.assertIn("[REDACTED:github_token]", out)

    def test_ghp_classic(self):
        r = engine().Redactor()
        out = r.redact("token ghp_16C7e42F292c6912E7710c838347Ae178B4a")
        self.assertNotIn("ghp_16C7", out)

    def test_aws_key(self):
        r = engine().Redactor()
        out = r.redact("creds AKIAIOSFODNN7EXAMPLE ok")
        self.assertNotIn("AKIA", out)
        self.assertIn("[REDACTED:aws_key]", out)

    def test_jwt(self):
        r = engine().Redactor()
        tok = ("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
               "eyJzdWIiOiIxMjM0NTY3ODkwIn0."
               "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJVadQssw5c")
        out = r.redact("auth " + tok + " end")
        self.assertNotIn("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9", out)
        self.assertIn("[REDACTED:jwt]", out)

    def test_full_private_key_block(self):
        r = engine().Redactor()
        block = ("-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAA\n"
                 "-----END RSA PRIVATE KEY-----")
        out = r.redact("keys: " + block)
        self.assertNotIn("MIIEowIBAA", out)
        self.assertIn("[REDACTED:private_key]", out)

    def test_bare_begin_private_key(self):
        r = engine().Redactor()
        out = r.redact("truncated -----BEGIN RSA PRIVATE KEY-----")
        self.assertNotIn("BEGIN RSA", out)

    def test_slack_token(self):
        r = engine().Redactor()
        out = r.redact("xoxb-123456789-abcdefghij")
        self.assertNotIn("xoxb-", out)

    def test_openai_style_key(self):
        r = engine().Redactor()
        out = r.redact("key sk-projabcdefghijklmnopqrstuvwxyz1234")
        self.assertNotIn("sk-proj", out)

    def test_bearer_header(self):
        r = engine().Redactor()
        out = r.redact("Authorization: Bearer AbCdEf123456789012345")
        self.assertNotIn("AbCdEf123456789012345", out)

    def test_assignment_value_only(self):
        r = engine().Redactor()
        out = r.redact('password = "Hunter2Hunter2Hx"')
        self.assertNotIn("Hunter2Hunter2Hx", out)
        self.assertIn("password", out)  # keyword preserved

    def test_assignment_requires_two_char_classes(self):
        r = engine().Redactor()
        benign = "password = abcdefghijklmnop"
        self.assertEqual(r.redact(benign), benign)

    def test_email_pii(self):
        r = engine().Redactor()
        out = r.redact("contact jane.doe@example.com now")
        self.assertNotIn("jane.doe@example.com", out)
        self.assertIn("[REDACTED:email]", out)

    def test_counts_accumulate(self):
        r = engine().Redactor()
        r.redact("a@example.com b@example.com c@example.com")
        self.assertEqual(r.counts.get("email"), 3)
        self.assertEqual(r.total, 3)


class TestLuhnGate(TmpDir):

    def test_valid_card_redacted(self):
        r = engine().Redactor()
        out = r.redact("card 4111 1111 1111 1111 end")
        self.assertIn("[REDACTED:credit_card]", out)

    def test_invalid_card_kept(self):
        r = engine().Redactor()
        text = "card 4111 1111 1111 1112 end"
        self.assertEqual(r.redact(text), text)

    def test_version_numbers_not_cards(self):
        r = engine().Redactor()
        text = "build 1.2.3.4 and 10.20.30.40 and 20260101"
        self.assertEqual(r.redact(text), text)


class TestRedactionHardening(TmpDir):

    def test_idempotent_on_markers(self):
        r = engine().Redactor()
        once = r.redact("token: ghp_" + "A" * 36)
        twice = r.redact(once)
        self.assertEqual(once, twice)

    def test_excerpt_bounded_and_redacted(self):
        r = engine().Redactor()
        secret = "ghp_" + "B" * 36
        out = r.excerpt("x" * 5000 + " " + secret)
        self.assertLessEqual(len(out), 163)
        self.assertNotIn(secret, out)
        self.assertTrue(out.endswith("..."))

    def test_excerpt_strips_control_chars(self):
        r = engine().Redactor()
        out = r.excerpt("abc\x00\x01\x07def")
        self.assertNotIn("\x00", out)
        self.assertNotIn("\x07", out)

    def test_excerpt_empty(self):
        self.assertEqual(engine().Redactor().excerpt(""), "")

    def test_repeated_runs_deterministic(self):
        cm = engine()
        secret = "AKIA" + "Z" * 16
        a = cm.Redactor().redact("k " + secret)
        b = cm.Redactor().redact("k " + secret)
        self.assertEqual(a, b)


if __name__ == "__main__":
    unittest.main()
