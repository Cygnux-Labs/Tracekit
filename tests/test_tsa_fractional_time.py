"""Regression tests for RFC 3161 fractional GeneralizedTime handling (#1267)."""
import datetime
import unittest

from tracekit.anchor.tsa import AnchorError, _generalized_time, valid_at


class GeneralizedTimeTests(unittest.TestCase):
    def test_fraction_is_preserved(self):
        self.assertEqual(
            _generalized_time("20261205123456.123456Z"),
            datetime.datetime(2026, 12, 5, 12, 34, 56, 123456,
                              tzinfo=datetime.timezone.utc),
        )
        self.assertEqual(_generalized_time("20261205123456.1Z").microsecond, 100000)
        self.assertEqual(_generalized_time("20261205123456Z").microsecond, 0)

    def test_fractional_upper_boundary_is_not_rounded_down(self):
        entry = {"validFor": {"start": "2026-12-05T00:00:00Z",
                              "end": "2026-12-05T12:34:56Z"}}
        self.assertTrue(valid_at(entry, _generalized_time("20261205123456Z")))
        self.assertFalse(valid_at(entry, _generalized_time("20261205123456.000001Z")))

    def test_rejects_inexact_or_non_utc_forms(self):
        for text in ("20261205123456.1234567Z", "20261205123456+0000",
                     "20261205123456.1+0000", "20261205123456. Z",
                     "20261305123456Z", "20261205123456garbage"):
            with self.subTest(text=text):
                with self.assertRaises(AnchorError):
                    _generalized_time(text)


if __name__ == "__main__":
    unittest.main()
