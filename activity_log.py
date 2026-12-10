
import csv
import os
from datetime import datetime


def log_activity(action, details="", username="system"):
    log_file = "analysis-reports/activity_log.csv"

    os.makedirs("analysis-reports", exist_ok=True)

    file_exists = os.path.isfile(log_file)

    try:
        with open(log_file, "a", newline="") as file:
            writer = csv.writer(file)

            if not file_exists:
                writer.writerow(["Timestamp", "Username", "Action", "Details"])

            writer.writerow([
                datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                username,
                action,
                details
            ])

        return True

    except Exception as error:
        print(f"Activity logging error: {error}")
        return False
