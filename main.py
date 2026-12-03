import json
import os
import pathlib
import sys
import time
import webbrowser

# Reconfigure stdout to UTF-8 so Unicode block characters render correctly
# on Windows terminals that default to a narrow codepage (e.g. cp1252).
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

from detector import SuspiciousLoginDetector

# ANSI Colors for Terminal Animation
CYAN = "\033[96m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
RED = "\033[91m"
BOLD = "\033[1m"
RESET = "\033[0m"


def animate_text(text, delay=0.02):
    for ch in text:
        sys.stdout.write(ch)
        sys.stdout.flush()
        time.sleep(delay)
    print()


def progress_bar(total_steps=24, delay=0.04):
    for i in range(total_steps + 1):
        percent = int((i / total_steps) * 100)
        bar = "█" * i + "░" * (total_steps - i)
        sys.stdout.write(f"\r{CYAN}[SCANNING] |{bar}| {percent}%{RESET}")
        sys.stdout.flush()
        time.sleep(delay)
    print("\n")


def main():
    base_dir = os.path.dirname(os.path.abspath(__file__))
    data_path = os.path.join(base_dir, "data", "login_logs.csv")
    output_json_path = os.path.join(base_dir, "alerts_report.json")
    web_data_path = os.path.join(base_dir, "web", "results_data.js")
    dashboard_html_path = os.path.join(base_dir, "web", "index.html")

    print(f"{BOLD}{CYAN}=============================================================={RESET}")
    animate_text(f"{BOLD}{CYAN}   SUSPICIOUS LOGIN BEHAVIOUR DETECTION SYSTEM (ANIMATED)   {RESET}", 0.015)
    print(f"{BOLD}{CYAN}=============================================================={RESET}")

    detector = SuspiciousLoginDetector(max_failed_attempts=3, unusual_hours=(1, 4))
    try:
        logs = detector.load_logs(data_path)
    except (FileNotFoundError, ValueError) as e:
        print(f"\n{RED}[ERROR]{RESET} {e}")
        sys.exit(1)
    print(f"Loaded {BOLD}{len(logs)}{RESET} authentication records from CSV...\n")

    progress_bar()

    results = detector.analyze_all(logs)
    suspicious_events = [r for r in results if r["is_suspicious"]]

    for item in results:
        time.sleep(0.25)
        if item["risk_level"] == "HIGH":
            color = RED
            badge = "[HIGH ALERT]"
        elif item["risk_level"] == "MEDIUM":
            color = YELLOW
            badge = "[WARNING]   "
        else:
            color = GREEN
            badge = "[SAFE]      "

        print(
            f"{color}{badge}{RESET} Log #{item['log_id']} | User: {BOLD}{item['user_id']}{RESET} "
            f"| Country: {item['country']} | Score: {color}{item['risk_score']}/100{RESET}"
        )
        for reason in item["reasons"]:
            print(f"   {color}-> {reason}{RESET}")

    # Save JSON report
    with open(output_json_path, "w", encoding="utf-8") as f:
        json.dump(suspicious_events, f, indent=4)

    # Export data for Animated Web Dashboard
    with open(web_data_path, "w", encoding="utf-8") as f:
        f.write("const DETECTION_RESULTS = " + json.dumps(results, indent=2) + ";\n")

    print(f"\n{BOLD}Total Suspicious Events Found: {RED}{len(suspicious_events)}{RESET}")
    print(f"JSON Report saved to: {output_json_path}")
    print(f"{CYAN}Launching Animated Security Dashboard in your browser...{RESET}")

    # Use Path.as_uri() which correctly generates file:///C:/... on Windows
    webbrowser.open(pathlib.Path(os.path.abspath(dashboard_html_path)).as_uri())


if __name__ == "__main__":
    main()
