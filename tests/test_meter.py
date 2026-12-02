"""Metering model tests: exact hand-computed arithmetic."""

from util import TmpDir, engine


def E(order, etype, content, tokens=None):
    cm = engine()
    return cm.Event(order, etype, "src", content, tokens)


class TestEstimator(TmpDir):

    def test_empty_content_zero_tokens(self):
        self.assertEqual(E(1, "user", "").tokens, 0)

    def test_exact_multiple(self):
        self.assertEqual(E(1, "user", "abcd").tokens, 1)

    def test_rounds_up(self):
        self.assertEqual(E(1, "user", "ab").tokens, 1)
        self.assertEqual(E(1, "user", "abcde").tokens, 2)

    def test_given_used_when_valid(self):
        self.assertEqual(E(1, "user", "x" * 100, 7).tokens, 7)

    def test_given_out_of_range_falls_back(self):
        self.assertEqual(E(1, "user", "x" * 400, 10 ** 10).tokens, 100)


class TestTurnModel(TmpDir):

    def test_turns_counted_by_user_events(self):
        cm = engine()
        evs = [E(1, "system", "s"), E(2, "user", "u"), E(3, "assistant", "a"),
               E(4, "user", "u2"), E(5, "assistant", "a2")]
        m = cm.Meter(evs, None)
        self.assertEqual(m.total_turns, 2)

    def test_no_user_events_is_one_turn(self):
        cm = engine()
        evs = [E(1, "assistant", "a"), E(2, "other", "o")]
        m = cm.Meter(evs, None)
        self.assertEqual(m.total_turns, 1)

    def test_carried_exact_hand_computed(self):
        cm = engine()
        evs = [
            E(1, "system", "a" * 40),      # 10 tokens, alive turns 1-2 -> 2
            E(2, "user", "b" * 40),        # turn 1
            E(3, "assistant", "c" * 80),   # 20 tokens, alive turns 1-2 -> 2
            E(4, "user", "d" * 40),        # turn 2
            E(5, "assistant", "e" * 40),   # 10 tokens, turn 2 -> 1
        ]
        m = cm.Meter(evs, None)
        self.assertEqual(m.total_turns, 2)
        self.assertEqual(m.turns_alive(evs[0]), 2)
        self.assertEqual(m.carried(evs[2]), 40)
        self.assertEqual(m.billed_input, 10 * 2 + 10 * 2 + 20 * 2 + 10 * 1 + 10 * 1)
        self.assertEqual(m.total_tokens, 60)

    def test_billed_never_below_total(self):
        cm = engine()
        evs = [E(1, "user", "x" * 400), E(2, "assistant", "y" * 400)]
        m = cm.Meter(evs, None)
        self.assertGreaterEqual(m.billed_input, m.total_tokens)


class TestWindowAndUtilization(TmpDir):

    def test_default_window_used_when_none(self):
        cm = engine()
        m = cm.Meter([E(1, "user", "x")], None)
        self.assertEqual(m.effective_window, cm.DEFAULT_WINDOW_TOKENS)

    def test_user_window_wins(self):
        cm = engine()
        m = cm.Meter([E(1, "user", "x")], 123_456)
        self.assertEqual(m.effective_window, 123_456)

    def test_utilization_fraction(self):
        cm = engine()
        m = cm.Meter([E(1, "user", "x" * 400)], 1000)  # 100 tokens / 1000
        self.assertAlmostEqual(m.utilization(), 0.1)

    def test_utilization_capped_at_one(self):
        cm = engine()
        m = cm.Meter([E(1, "user", "x" * 8_000_000)], 1000)  # 2M tokens
        self.assertEqual(m.utilization(), 1.0)


class TestAggregation(TmpDir):

    def test_by_type_sums(self):
        cm = engine()
        evs = [E(1, "user", "x" * 400), E(2, "assistant", "y" * 400),
               E(3, "user", "z" * 800)]
        m = cm.Meter(evs, None)
        rows = dict((t, (tok, car)) for t, tok, car in m.by_type())
        self.assertEqual(rows["user"][0], 100 + 200)
        self.assertEqual(rows["assistant"][0], 100)

    def test_top_consumers_ordered(self):
        cm = engine()
        evs = [E(1, "user", "x" * 400), E(2, "assistant", "y" * 4000),
               E(3, "user", "z" * 800)]
        m = cm.Meter(evs, None)
        top = m.top_consumers(2)
        self.assertEqual(top[0].order, 2)
        self.assertEqual(top[1].order, 3)


if __name__ == "__main__":
    unittest.main()
