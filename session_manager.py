
import json
import os
import uuid
from datetime import datetime


SESSION_FILE = "analysis-reports/sessions.json"

current_session = None


def load_saved_sessions():
    try:
        if not os.path.exists(SESSION_FILE):
            return []

        with open(SESSION_FILE, "r") as file:
            return json.load(file)

    except (json.JSONDecodeError, OSError) as error:
        print(f"Error loading sessions: {error}")
        return []


def save_sessions(sessions):
    try:
        os.makedirs(os.path.dirname(SESSION_FILE), exist_ok=True)

        with open(SESSION_FILE, "w") as file:
            json.dump(sessions, file, indent=4, default=str)

        return True

    except Exception as error:
        print(f"Error saving sessions: {error}")
        return False


def start_session(username, role):
    global current_session

    current_session = {
        "session_id": str(uuid.uuid4()),
        "username": username,
        "role": role,
        "login_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "logout_time": None,
        "status": "active",
        "capture_file": None,
        "analysis_results": {}
    }

    sessions = load_saved_sessions()
    sessions.append(current_session.copy())
    save_sessions(sessions)

    return current_session


def update_current_session(capture_file=None, analysis_results=None):
    global current_session

    if current_session is None:
        return False

    if capture_file is not None:
        current_session["capture_file"] = capture_file

    if analysis_results is not None:
        current_session["analysis_results"] = analysis_results

    sessions = load_saved_sessions()

    for session in sessions:
        if session["session_id"] == current_session["session_id"]:
            session.update(current_session)
            break

    return save_sessions(sessions)


def end_session():
    global current_session

    if current_session is None:
        return None

    current_session["logout_time"] = datetime.now().strftime(
        "%Y-%m-%d %H:%M:%S"
    )
    current_session["status"] = "completed"

    session_record = current_session.copy()

    sessions = load_saved_sessions()

    for session in sessions:
        if session["session_id"] == current_session["session_id"]:
            session.update(session_record)
            break

    save_sessions(sessions)
    current_session = None

    return session_record


def get_current_session():
    return current_session
