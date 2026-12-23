import os
from werkzeug.utils import secure_filename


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
