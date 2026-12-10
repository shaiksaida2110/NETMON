
import json
import os


def save_results(data, file_path="analysis-reports/analysis_results.json"):
    try:
        os.makedirs(os.path.dirname(file_path), exist_ok=True)

        with open(file_path, "w") as file:
            json.dump(data, file, indent=4)

        return True

    except Exception as error:
        print(f"Error saving results: {error}")
        return False


def load_results(file_path="analysis-reports/analysis_results.json"):
    try:
        with open(file_path, "r") as file:
            return json.load(file)

    except FileNotFoundError:
        print("No saved analysis results found.")
        return {}

    except Exception as error:
        print(f"Error loading results: {error}")
        return {}
