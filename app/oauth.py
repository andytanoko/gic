import os
from functools import wraps
import requests
from flask import abort, current_app, request, redirect, url_for, jsonify
from .sessions import session_user


def is_github_oauth_configured() -> bool:
    return bool(os.getenv("GITHUB_CLIENT_ID") and os.getenv("GITHUB_CLIENT_SECRET"))


def parse_github_profile(data):
    user_id = data["id"]
    login = data["login"]
    if isinstance(user_id, bool) or not isinstance(user_id, int) or user_id <= 0:
        raise ValueError("Invalid user ID")
    if not isinstance(login, str) or not login:
        raise ValueError("Invalid login")
    return {"id": str(user_id), "login": login}


def get_authenticated_user():
    """Supports both browser session login and CLI GitHub Bearer token."""
    user = session_user()
    if user:
        return user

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

        try:
            resp = requests.get(
                "https://api.github.com/user",
                headers={"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json"},
                timeout=5,
            )
        except requests.RequestException:
            current_app.logger.warning("GitHub bearer authentication service unavailable")
            abort(503, description="GitHub authentication is unavailable.")
        if resp.status_code == 200:
            try:
                return parse_github_profile(resp.json())
            except (ValueError, KeyError, TypeError):
                current_app.logger.warning("GitHub returned an invalid user profile")
                abort(502, description="GitHub returned an invalid user profile.")
        if resp.status_code not in (401, 403):
            current_app.logger.warning("GitHub bearer authentication failed with status %s", resp.status_code)
            abort(503, description="GitHub authentication is unavailable.")
    return None


def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        user = get_authenticated_user()
        if not user:
            if request.headers.get("Authorization") or request.accept_mimetypes.best == "application/json":
                return jsonify({"error": "Unauthorized"}), 401
            endpoint = "main.login_github" if is_github_oauth_configured() else "main.login"
            return redirect(url_for(endpoint))
        request.current_user = user
        return f(*args, **kwargs)

    return decorated
