import os
from werkzeug.serving import WSGIRequestHandler
from werkzeug.utils import secure_filename


class CsrfHeaderRequestHandler(WSGIRequestHandler):
    """The development server drops header names containing "_"; this keeps the `csrf_token` one."""

    def make_environ(self):
        environ = super().make_environ()
        token = self.headers.get("csrf_token")
        if token:
            environ["HTTP_CSRF_TOKEN"] = token
        return environ


def get_allowed_extensions() -> set:
    raw = os.getenv("ALLOWED_EXTENSIONS", "txt,pdf,png,jpg,jpeg,csv,json,md,zip")
    return {ext.strip().lower() for ext in raw.split(",") if ext.strip()}


def validate_and_sanitize_filename(filename: str) -> tuple[bool, str]:
    if not filename or "." not in filename:
        return False, "Invalid filename or missing extension."
    safe_name = secure_filename(filename)
    if not safe_name or "." not in safe_name:
        return False, "Filename failed security sanitization."
    ext = safe_name.rsplit(".", 1)[1].lower()
    if ext not in get_allowed_extensions():
        return False, f"File type '.{ext}' is not allowed."
    return True, safe_name
