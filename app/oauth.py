import os
from functools import wraps
import requests
from flask import current_app, session, request, redirect, url_for, jsonify


def is_github_oauth_configured() -> bool:
    return bool(os.getenv("GITHUB_CLIENT_ID") and os.getenv("GITHUB_CLIENT_SECRET"))


def get_authenticated_user():
    """Supports both browser session login and CLI GitHub Bearer token."""
    if "user" in session:
        return session["user"]

    auth_header = request.headers.get("Authorization", "")
    if auth_header.startswith("Bearer "):
        token = auth_header.split(" ", 1)[1].strip()
        if token == "dev-local-token":
            if (
                current_app.config.get("LOCAL_AUTH_ENABLED", False)
                and not is_github_oauth_configured()
            ):
                return {"id": "local_dev_user", "login": "dev_user"}
            return None

        resp = requests.get(
            "https://github.com",
            headers={"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json"},
            timeout=5,
        )
        if resp.status_code == 200:
            data = resp.json()
            return {"id": str(data["id"]), "login": data["login"]}
    return None


def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        user = get_authenticated_user()
        if not user:
            if request.headers.get("Authorization") or request.accept_mimetypes.best == "application/json":
                return jsonify({"error": "Unauthorized"}), 401
            return redirect(url_for("main.login"))
        request.current_user = user
        return f(*args, **kwargs)

    return decorated
