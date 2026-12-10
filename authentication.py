
import json
import os
import bcrypt

USER_FILE = "analysis-reports/users.json"
MAX_ATTEMPTS = 3


def load_users():
    if not os.path.exists(USER_FILE):
        return {}

    with open(USER_FILE, "r") as file:
        return json.load(file)


def save_users(users):
    os.makedirs(os.path.dirname(USER_FILE), exist_ok=True)

    with open(USER_FILE, "w") as file:
        json.dump(users, file, indent=4)


def register_user(username, password, role="user"):
    if not username or not password:
        return False

    users = load_users()

    if username in users:
        print("Username already exists.")
        return False

    hashed_password = bcrypt.hashpw(
        password.encode("utf-8"),
        bcrypt.gensalt()
    )

    users[username] = {
        "password": hashed_password.decode("utf-8"),
        "role": role,
        "failed_attempts": 0,
        "locked": False
    }

    save_users(users)
    return True


def login_user(username, password):

    users = load_users()

    if username not in users:
        return False

    user = users[username]

    # Support existing accounts
    user.setdefault("failed_attempts", 0)
    user.setdefault("locked", False)

    # Check account lock
    if user["locked"]:
        print("Account locked. Contact the administrator.")
        return False

    stored_password = user["password"].encode("utf-8")

    if bcrypt.checkpw(password.encode("utf-8"), stored_password):

        user["failed_attempts"] = 0
        save_users(users)

        return user["role"]

    # Incorrect password
    user["failed_attempts"] += 1

    remaining = MAX_ATTEMPTS - user["failed_attempts"]

    if user["failed_attempts"] >= MAX_ATTEMPTS:
        user["locked"] = True
        print("Account locked after 3 failed login attempts.")
    else:
        print(f"Incorrect password. {remaining} attempts remaining.")

    save_users(users)

    return False


def unlock_user(username):
    users = load_users()

    if username not in users:
        return False

    users[username]["failed_attempts"] = 0
    users[username]["locked"] = False

    save_users(users)
    return True
