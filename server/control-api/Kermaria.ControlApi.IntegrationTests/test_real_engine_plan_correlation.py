"""LAB_ONLY regression: correlation must never fall back to event order/time."""
import copy
import unittest
from real_engine_plan import assert_plan_correlation


class CorrelationTests(unittest.TestCase):
    def setUp(self):
        self.events = [{"event": "provider_plan", "mode": "LAB_ONLY", "status": 503,
                        "organization": "org-a", "correlation_id": c * 32} for c in "ab"]
        self.outcomes = [{"Action": "engine.provider.plan", "Result": "engine_refused_unavailable",
                          "Organization": "org-a", "CorrelationId": c * 32} for c in "ab"]

    def test_reversed_order_without_timestamps_is_accepted(self):
        assert_plan_correlation(self.events, self.outcomes[::-1])

    def test_wrong_id_even_with_same_timestamp_is_rejected(self):
        self.events[1]["correlation_id"] = "c" * 32
        for value in self.events + self.outcomes:
            value["timestamp_unix_seconds"] = 1234
            value["At"] = "1970-01-01T00:20:34Z"
        with self.assertRaises(RuntimeError):
            assert_plan_correlation(self.events, self.outcomes)

    def test_missing_invalid_duplicate_or_extra_ids_are_rejected(self):
        for field, source in [("correlation_id", self.events), ("CorrelationId", self.outcomes)]:
            for invalid in [None, "", "A" * 32, "a" * 31, "a" * 33, "a" * 30 + "\r\n", "é" * 32, "a" * 32]:
                with self.subTest(field=field, invalid=invalid):
                    changed = copy.deepcopy(source)
                    changed[1][field] = invalid
                    with self.assertRaises(RuntimeError):
                        assert_plan_correlation(changed if source is self.events else self.events,
                                                changed if source is self.outcomes else self.outcomes)
        for events, outcomes in [(self.events[:1], self.outcomes), (self.events, self.outcomes[:1]),
                                 (self.events + self.events[:1], self.outcomes)]:
            with self.assertRaises(RuntimeError):
                assert_plan_correlation(events, outcomes)

    def test_inconsistent_context_or_status_is_rejected(self):
        for field, value in [("status", 200), ("organization", "org-other"), ("mode", "PROD"), ("event", "other")]:
            changed = copy.deepcopy(self.events)
            changed[0][field] = value
            with self.assertRaises(RuntimeError):
                assert_plan_correlation(changed, self.outcomes)
        for field, value in [("Organization", "org-other"), ("Action", "other"), ("Result", "candidate")]:
            changed = copy.deepcopy(self.outcomes)
            changed[0][field] = value
            with self.assertRaises(RuntimeError):
                assert_plan_correlation(self.events, changed)


if __name__ == "__main__":
    unittest.main()
