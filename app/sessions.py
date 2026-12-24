import hashlib
import secrets
import threading
import time

from flask import current_app, session


class SessionRegistry:
    def __init__(self):
        self._sessions = {}
        self._lock = threading.Lock()

    @staticmethod
    def _token_hash(token):
        return hashlib.sha256(token.encode("ascii")).hexdigest()

    def create(self, user_id, lifetime, old_token=None):
        token = secrets.token_urlsafe(32)
        now = time.monotonic()
        with self._lock:
            self._sessions = {
                key: value for key, value in self._sessions.items() if value[1] > now
            }
            if old_token:
                self._sessions.pop(self._token_hash(old_token), None)
            self._sessions[self._token_hash(token)] = (str(user_id), now + lifetime)
        return token

    def is_active(self, token, user_id):
        key = self._token_hash(token)
        with self._lock:
            entry = self._sessions.get(key)
            if entry is None:
                return False
            if entry[1] <= time.monotonic():
                del self._sessions[key]
                return False
            return entry[0] == str(user_id)

    def revoke(self, token):
        with self._lock:
            self._sessions.pop(self._token_hash(token), None)


def start_user_session(user):
    registry = current_app.extensions["auth_sessions"]
    token = registry.create(
        user["id"],
        current_app.permanent_session_lifetime.total_seconds(),
        session.get("auth_token"),
    )
    session.clear()
    session["user"] = user
    session["auth_token"] = token


def session_user():
    user = session.get("user")
    token = session.get("auth_token")
    if not isinstance(user, dict) or not isinstance(token, str):
        return None
    if not current_app.extensions["auth_sessions"].is_active(token, user.get("id")):
        session.clear()
        return None
    return user


def revoke_user_session():
    token = session.get("auth_token")
    if token:
        current_app.extensions["auth_sessions"].revoke(token)
    session.clear()
