
PERMISSIONS = {
    "admin": [
        "capture",
        "analyse",
        "detect",
        "export",
        "view_logs",
        "manage_users",
        "import",
        "search"
    ],

    "standard": [
        "import",
        "analyse",
        "detect",
        "search",
        "export"
    ],

    "restricted": [
        "analyse"
    ]
}


def check_permission(role, permission):

    # Support existing account role names
    if role == "user":
        role = "standard"
    elif role == "viewer":
        role = "restricted"

    return permission in PERMISSIONS.get(role, [])
