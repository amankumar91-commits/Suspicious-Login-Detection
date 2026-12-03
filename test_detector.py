import unittest
from datetime import datetime
from detector import SuspiciousLoginDetector


class TestSuspiciousLoginDetector(unittest.TestCase):
    def setUp(self):
        # A fresh detector is created before every test method.
        self.detector = SuspiciousLoginDetector(max_failed_attempts=3, unusual_hours=(1, 4))

    def _make_log(self, **kwargs):
        """Return a minimal valid log dict with sensible defaults."""
        base = {
            "log_id": "1",
            "user_id": "test_user",
            "timestamp": "2026-12-01 10:00:00",
            "parsed_time": datetime(2026, 12, 1, 10, 0, 0),
            "ip_address": "103.21.58.12",
            "country": "India",
            "device": "Chrome_Windows",
            "status": "SUCCESS",
            "failed_attempts_last_1h": 0,
        }
        base.update(kwargs)
        return base

    # ------------------------------------------------------------------
    # Normal / safe login
    # ------------------------------------------------------------------
    def test_normal_login(self):
        log = self._make_log()
        result = self.detector.evaluate_log(log)
        self.assertFalse(result["is_suspicious"])
        self.assertEqual(result["risk_level"], "LOW")
        self.assertEqual(result["risk_score"], 0)

    # ------------------------------------------------------------------
    # Brute-force detection
    # ------------------------------------------------------------------
    def test_brute_force_login(self):
        log = self._make_log(
            log_id="2",
            timestamp="2026-12-01 12:00:00",
            parsed_time=datetime(2026, 12, 1, 12, 0, 0),
            status="FAILED",
            failed_attempts_last_1h=5,
        )
        result = self.detector.evaluate_log(log)
        self.assertTrue(result["is_suspicious"])
        self.assertEqual(result["risk_level"], "MEDIUM")
        self.assertIn("High failed attempts", result["reasons"][0])

    # ------------------------------------------------------------------
    # Unusual login hour — hour 2 is inside unusual_hours=(1,4)
    # ------------------------------------------------------------------
    def test_unusual_hour_flagged(self):
        log = self._make_log(
            log_id="3",
            timestamp="2026-12-01 02:30:00",
            parsed_time=datetime(2026, 12, 1, 2, 30, 0),
        )
        result = self.detector.evaluate_log(log)
        self.assertTrue(result["is_suspicious"])
        self.assertEqual(result["risk_level"], "MEDIUM")
        self.assertTrue(any("Unusual login hour" in r for r in result["reasons"]))

    # ------------------------------------------------------------------
    # Unusual hour boundary — hour 4 must NOT be flagged
    # (upper bound is exclusive: hours 1, 2, 3 only)
    # ------------------------------------------------------------------
    def test_hour_4_is_not_unusual(self):
        log = self._make_log(
            log_id="4",
            timestamp="2026-12-01 04:00:00",
            parsed_time=datetime(2026, 12, 1, 4, 0, 0),
        )
        result = self.detector.evaluate_log(log)
        self.assertFalse(any("Unusual login hour" in r for r in result["reasons"]))

    # ------------------------------------------------------------------
    # Suspicious / high-risk device
    # ------------------------------------------------------------------
    def test_tor_browser_flagged(self):
        log = self._make_log(log_id="5", device="Tor_Browser")
        result = self.detector.evaluate_log(log)
        self.assertTrue(result["is_suspicious"])
        self.assertTrue(any("Suspicious device" in r for r in result["reasons"]))

    def test_unknown_device_flagged(self):
        log = self._make_log(log_id="6", device="Unknown_Linux")
        result = self.detector.evaluate_log(log)
        self.assertTrue(result["is_suspicious"])

    # ------------------------------------------------------------------
    # Impossible travel
    # ------------------------------------------------------------------
    def test_impossible_travel_flagged(self):
        # First successful login from India
        log1 = self._make_log(
            log_id="7",
            timestamp="2026-12-01 14:30:00",
            parsed_time=datetime(2026, 12, 1, 14, 30, 0),
            country="India",
            status="SUCCESS",
        )
        self.detector.evaluate_log(log1)

        # 15 minutes later from Russia — physically impossible
        log2 = self._make_log(
            log_id="8",
            timestamp="2026-12-01 14:45:00",
            parsed_time=datetime(2026, 12, 1, 14, 45, 0),
            country="Russia",
            device="Unknown_Linux",
            status="SUCCESS",
        )
        result = self.detector.evaluate_log(log2)
        self.assertTrue(result["is_suspicious"])
        self.assertEqual(result["risk_level"], "HIGH")
        self.assertTrue(any("Impossible travel" in r for r in result["reasons"]))

    def test_no_impossible_travel_across_sufficient_time(self):
        """Country change after 3+ hours should NOT trigger impossible-travel."""
        log1 = self._make_log(
            log_id="9",
            timestamp="2026-12-01 10:00:00",
            parsed_time=datetime(2026, 12, 1, 10, 0, 0),
            country="India",
            status="SUCCESS",
        )
        self.detector.evaluate_log(log1)

        log2 = self._make_log(
            log_id="10",
            timestamp="2026-12-01 13:30:00",
            parsed_time=datetime(2026, 12, 1, 13, 30, 0),
            country="Singapore",
            status="SUCCESS",
        )
        result = self.detector.evaluate_log(log2)
        self.assertFalse(any("Impossible travel" in r for r in result["reasons"]))

    # ------------------------------------------------------------------
    # analyze_all resets user history between runs
    # ------------------------------------------------------------------
    def test_analyze_all_resets_history(self):
        log = self._make_log(
            log_id="11",
            timestamp="2026-12-01 10:00:00",
            parsed_time=datetime(2026, 12, 1, 10, 0, 0),
            country="India",
            status="SUCCESS",
        )
        self.detector.analyze_all([log])
        # Second analyze_all call must not carry over history from the first run
        second_results = self.detector.analyze_all([log])
        self.assertFalse(any("Impossible travel" in r for r in second_results[0]["reasons"]))

    # ------------------------------------------------------------------
    # risk_score is capped at 100
    # ------------------------------------------------------------------
    def test_risk_score_capped_at_100(self):
        # Brute force (45) + unusual hour (25) + risky device (30) = 100 exact
        log = self._make_log(
            log_id="12",
            timestamp="2026-12-01 02:00:00",
            parsed_time=datetime(2026, 12, 1, 2, 0, 0),
            device="Tor_Browser",
            status="FAILED",
            failed_attempts_last_1h=5,
        )
        result = self.detector.evaluate_log(log)
        self.assertLessEqual(result["risk_score"], 100)

    # ------------------------------------------------------------------
    # HIGH risk label
    # ------------------------------------------------------------------
    def test_high_risk_label(self):
        # Brute force (45) + risky device (30) = 75 >= 60 → HIGH
        log = self._make_log(
            log_id="13",
            device="Tor_Browser",
            status="FAILED",
            failed_attempts_last_1h=5,
        )
        result = self.detector.evaluate_log(log)
        self.assertEqual(result["risk_level"], "HIGH")


if __name__ == "__main__":
    unittest.main()
