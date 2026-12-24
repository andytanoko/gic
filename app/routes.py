import os
import re
from urllib.parse import urlsplit
import requests
from authlib.integrations.base_client.errors import OAuthError
from flask import (
    Blueprint, render_template, request, redirect, url_for,
    jsonify, send_file, current_app, flash
)
from flask_wtf.csrf import generate_csrf
from cryptography.exceptions import InvalidTag
from . import github_oauth
from .oauth import login_required, is_github_oauth_configured, parse_github_profile
from .sessions import start_user_session, revoke_user_session
from .utils import validate_and_sanitize_filename
from .encryption import encrypt_bytes, decrypt_bytes

main_bp = Blueprint("main", __name__)


def _user_dirs(user_id: str):
    user_id = str(user_id)
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", user_id):
        raise ValueError("Invalid user ID.")

    up_dir = os.path.join(current_app.config["UPLOAD_FOLDER"], user_id)
    dec_dir = os.path.join(current_app.config["DECRYPTED_FOLDER"], user_id)
    os.makedirs(up_dir, exist_ok=True)
    os.makedirs(dec_dir, exist_ok=True)
    return up_dir, dec_dir


def _is_api_request() -> bool:
    return bool(request.headers.get("Authorization")) or request.args.get("format") == "json"


@main_bp.route("/")
def index():
    return redirect(url_for("main.dashboard"))


@main_bp.route("/login", methods=["GET", "POST"])
def login():
    oauth_enabled = is_github_oauth_configured()
    local_auth_enabled = current_app.config["LOCAL_AUTH_ENABLED"] and not oauth_enabled
    if request.method == "POST" and local_auth_enabled:
        username = request.form.get("username", "dev_user").strip()
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", username):
            flash("Use 1-64 letters, numbers, dots, underscores, or hyphens.", "error")
            return redirect(url_for("main.login"))
        start_user_session({"id": "local_dev_user", "login": username})
        return redirect(url_for("main.dashboard"))
    status = 403 if request.method == "POST" else 200
    return render_template(
        "login.html",
        oauth_enabled=oauth_enabled,
        local_auth_enabled=local_auth_enabled,
    ), status


@main_bp.route("/login/github")
def login_github():
    if not is_github_oauth_configured():
        return redirect(url_for("main.login"))
    app_url = current_app.config["APP_URL"]
    if not app_url:
        return github_oauth.github.authorize_redirect(url_for("main.authorize", _external=True))
    # The OAuth state cookie must be set on the same host that receives the callback.
    if request.host.lower() != urlsplit(app_url).netloc:
        return redirect(app_url + url_for("main.login_github"))
    return github_oauth.github.authorize_redirect(app_url + url_for("main.authorize"))


@main_bp.route("/authorize")
def authorize():
    try:
        token = github_oauth.github.authorize_access_token()
        resp = github_oauth.github.get("user", token=token)
        resp.raise_for_status()
        user = parse_github_profile(resp.json())
    except OAuthError:
        current_app.logger.warning("GitHub OAuth authorization failed")
        flash("GitHub authorization failed. Please try again.", "error")
        return redirect(url_for("main.login"))
    except (requests.RequestException, ValueError, KeyError, TypeError):
        current_app.logger.warning("GitHub OAuth profile lookup failed")
        flash("GitHub authentication is unavailable. Please try again.", "error")
        return redirect(url_for("main.login"))
    start_user_session(user)
    return redirect(url_for("main.dashboard"))


@main_bp.route("/logout", methods=["POST"])
@login_required
def logout():
    user = request.current_user
    revoke_user_session()
    try:
        _, dec_dir = _user_dirs(user["id"])
        for fname in os.listdir(dec_dir):
            os.remove(os.path.join(dec_dir, fname))
    except OSError:
        current_app.logger.exception("Failed to purge decrypted files during logout")
        flash("Signed out, but some decrypted files could not be removed.", "error")
        return redirect(url_for("main.login"))
    return redirect(url_for("main.login"))


@main_bp.route("/csrf_token", methods=["GET"])
@login_required
def get_csrf():
    return jsonify({"csrf_token": generate_csrf()})


@main_bp.route("/dashboard")
@login_required
def dashboard():
    up_dir, dec_dir = _user_dirs(request.current_user["id"])
    encrypted_files = [f.replace("encrypted_", "", 1) for f in os.listdir(up_dir) if f.startswith("encrypted_")]
    decrypted_files = os.listdir(dec_dir)
    return render_template(
        "secure_file_storage.html",
        user=request.current_user,
        encrypted_files=encrypted_files,
        decrypted_files=decrypted_files,
    )


@main_bp.route("/file_upload", methods=["POST"])
@login_required
def file_upload():
    uploaded = request.files.get("file")
    password = request.form.get("password", "")

    if not uploaded or not password:
        msg = "Both file and encryption password are required."
        return (jsonify({"error": msg}), 400) if _is_api_request() else (flash(msg, "error") or redirect(url_for("main.dashboard")))

    valid, result = validate_and_sanitize_filename(uploaded.filename)
    if not valid:
        return (jsonify({"error": result}), 400) if _is_api_request() else (flash(result, "error") or redirect(url_for("main.dashboard")))

    raw_bytes = uploaded.read()

    # TODO: Scan uploads for malware before storage.
    current_app.logger.warning("TODO: Malware scanning is not implemented; upload is not scanned.")

    encrypted_data = encrypt_bytes(raw_bytes, password)
    up_dir, _ = _user_dirs(request.current_user["id"])
    save_path = os.path.join(up_dir, f"encrypted_{result}")

    try:
        f = open(save_path, "xb")
    except FileExistsError:
        msg = f"A file named '{result}' already exists."
        return (jsonify({"error": msg}), 409) if _is_api_request() else (flash(msg, "error") or redirect(url_for("main.dashboard")))
    try:
        with f:
            f.write(encrypted_data)
    except OSError:
        try:
            os.remove(save_path)
        except OSError:
            current_app.logger.exception("Failed to remove incomplete encrypted upload")
        raise

    current_app.logger.info(f"User {request.current_user['id']} uploaded encrypted_{result}")
    msg = f"Uploaded and encrypted '{result}'. Warning: malware scanning is TODO; file was not scanned."
    return (jsonify({"message": msg, "filename": result}), 201) if _is_api_request() else (flash(msg, "success") or redirect(url_for("main.dashboard")))


@main_bp.route("/file_retrieve/<filename>", methods=["POST"])
@login_required
def file_retrieve(filename):
    valid, safe_name = validate_and_sanitize_filename(filename)
    if not valid:
        return jsonify({"error": safe_name}), 400

    json_data = request.get_json(silent=True) if request.is_json else {}
    if not isinstance(json_data, dict):
        return jsonify({"error": "A JSON object is required."}), 400
    password = request.form.get("password") or json_data.get("password", "")
    if not isinstance(password, str) or not password:
        msg = "A decryption password is required."
        return (jsonify({"error": msg}), 400) if _is_api_request() or request.is_json else (flash(msg, "error") or redirect(url_for("main.dashboard")))
    up_dir, dec_dir = _user_dirs(request.current_user["id"])
    enc_path = os.path.join(up_dir, f"encrypted_{safe_name}")

    if not os.path.exists(enc_path):
        msg = "Encrypted file not found."
        return (jsonify({"error": msg}), 404) if _is_api_request() else (flash(msg, "error") or redirect(url_for("main.dashboard")))

    with open(enc_path, "rb") as f:
        encrypted_blob = f.read()

    try:
        decrypted_data = decrypt_bytes(encrypted_blob, password)
    except (InvalidTag, ValueError):
        msg = "Decryption failed: invalid password or corrupted file."
        return (jsonify({"error": msg}), 403) if _is_api_request() else (flash(msg, "error") or redirect(url_for("main.dashboard")))

    dec_path = os.path.join(dec_dir, safe_name)
    with open(dec_path, "wb") as f:
        f.write(decrypted_data)

    msg = f"File '{safe_name}' decrypted and ready for download."
    return (jsonify({"message": msg, "filename": safe_name}), 200) if _is_api_request() else (flash(msg, "success") or redirect(url_for("main.dashboard")))


@main_bp.route("/file_download/<filename>", methods=["GET"])
@login_required
def file_download(filename):
    valid, safe_name = validate_and_sanitize_filename(filename)
    if not valid:
        return jsonify({"error": safe_name}), 400

    _, dec_dir = _user_dirs(request.current_user["id"])
    dec_path = os.path.join(dec_dir, safe_name)
    if not os.path.exists(dec_path):
        msg = "Decrypted file not found. Retrieve/decrypt it first."
        return (jsonify({"error": msg}), 404) if _is_api_request() else (flash(msg, "error") or redirect(url_for("main.dashboard")))

    return send_file(dec_path, as_attachment=True, download_name=safe_name)


@main_bp.route("/file_list", methods=["GET"])
@login_required
def file_list():
    up_dir, dec_dir = _user_dirs(request.current_user["id"])
    encrypted = [f.replace("encrypted_", "", 1) for f in os.listdir(up_dir) if f.startswith("encrypted_")]
    decrypted = os.listdir(dec_dir)
    return jsonify({"encrypted_files": encrypted, "decrypted_files": decrypted})


@main_bp.route("/file_delete/<filename>", methods=["DELETE", "POST"])
@login_required
def file_delete(filename):
    valid, safe_name = validate_and_sanitize_filename(filename)
    if not valid:
        return jsonify({"error": safe_name}), 400

    up_dir, dec_dir = _user_dirs(request.current_user["id"])
    removed = False
    for path in (os.path.join(up_dir, f"encrypted_{safe_name}"), os.path.join(dec_dir, safe_name)):
        if os.path.exists(path):
            os.remove(path)
            removed = True

    if not removed:
        msg = "File not found."
        return (jsonify({"error": msg}), 404) if _is_api_request() else (flash(msg, "error") or redirect(url_for("main.dashboard")))

    msg = f"Deleted '{safe_name}' from storage."
    return (jsonify({"message": msg}), 200) if _is_api_request() else (flash(msg, "success") or redirect(url_for("main.dashboard")))
