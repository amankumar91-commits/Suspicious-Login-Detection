import csv
from datetime import datetime


class SuspiciousLoginDetector:
    """
    Detects suspicious login behaviour based on:
    1. Brute-force attempts (high failed attempts in 1 hour)
    2. Impossible travel / Country change within a short window
    3. Unusual login hours (e.g., 1 AM to 4 AM)
    4. Unrecognized / High-risk devices (e.g., Tor, Unknown_Linux)
    """

    def __init__(self, max_failed_attempts=3, unusual_hours=(1, 4)):
        self.max_failed_attempts = max_failed_attempts
        self.unusual_hours = unusual_hours
        self.user_history = {}

    def load_logs(self, filepath):
        """Load and parse login logs from a CSV file.

        Raises:
            FileNotFoundError: if the CSV file does not exist.
            ValueError: if a row contains invalid data types.
        """
        logs = []
        try:
            with open(filepath, mode="r", encoding="utf-8") as file:
                reader = csv.DictReader(file)
                for row_num, row in enumerate(reader, start=2):  # start=2: row 1 is header
                    try:
                        row["failed_attempts_last_1h"] = int(row["failed_attempts_last_1h"])
                    except (ValueError, KeyError) as e:
                        raise ValueError(
                            f"Row {row_num}: invalid value for 'failed_attempts_last_1h' — {e}"
                        ) from e
                    try:
                        row["parsed_time"] = datetime.strptime(row["timestamp"], "%Y-%m-%d %H:%M:%S")
                    except (ValueError, KeyError) as e:
                        raise ValueError(
                            f"Row {row_num}: invalid value for 'timestamp' — {e}"
                        ) from e
                    logs.append(row)
        except FileNotFoundError:
            raise FileNotFoundError(
                f"Login log file not found: {filepath}\n"
                "Make sure 'data/login_logs.csv' exists in the project directory."
            )
        return logs

    def evaluate_log(self, log):
        reasons = []
        risk_score = 0

        user = log["user_id"]
        current_time = log["parsed_time"]
        country = log["country"]
        device = log["device"]
        failed_attempts = log["failed_attempts_last_1h"]

        # Rule 1: Brute Force Detection
        if failed_attempts >= self.max_failed_attempts:
            reasons.append(f"High failed attempts ({failed_attempts} in last 1h)")
            risk_score += 45

        # Rule 2: Unusual Login Hour (Late night activity)
        # Range is exclusive on the upper bound: hour >= unusual_hours[0] and hour < unusual_hours[1]
        # so unusual_hours=(1, 4) flags hours 1, 2, 3 (not 4).
        if self.unusual_hours[0] <= current_time.hour < self.unusual_hours[1]:
            reasons.append(f"Unusual login hour ({current_time.strftime('%H:%M')})")
            risk_score += 25

        # Rule 3: High-risk / Unknown Device
        risky_keywords = ["Tor", "Unknown"]
        if any(keyword.lower() in device.lower() for keyword in risky_keywords):
            reasons.append(f"Suspicious device detected ({device})")
            risk_score += 30

        # Rule 4: Impossible Travel / Rapid Country Switch
        if user in self.user_history:
            last_log = self.user_history[user]
            time_diff_hours = (current_time - last_log["parsed_time"]).total_seconds() / 3600.0
            if country != last_log["country"] and time_diff_hours < 2.0:
                reasons.append(
                    f"Impossible travel: {last_log['country']} -> {country} in {time_diff_hours:.2f} hrs"
                )
                risk_score += 60

        # Update user history if login succeeded
        if log["status"] == "SUCCESS":
            self.user_history[user] = log

        risk_level = "LOW"
        if risk_score >= 60:
            risk_level = "HIGH"
        elif risk_score >= 25:
            risk_level = "MEDIUM"

        return {
            "log_id": log["log_id"],
            "user_id": user,
            "timestamp": log["timestamp"],
            "ip_address": log["ip_address"],
            "country": country,
            "device": device,
            "status": log["status"],
            "risk_score": min(risk_score, 100),
            "risk_level": risk_level,
            "is_suspicious": risk_score >= 25,
            "reasons": reasons,
        }

    def analyze_all(self, logs):
        """Analyze a list of log entries. Resets user history before each full scan."""
        self.user_history = {}
        results = []
        for log in logs:
            results.append(self.evaluate_log(log))
        return results
