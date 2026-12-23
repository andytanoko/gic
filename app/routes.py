import os
import re
from flask import (
    Blueprint, render_template, request, redirect, url_for,
    session, jsonify, send_file, current_app, flash
)
from flask_wtf.csrf import generate_csrf
from cryptography.exceptions import InvalidTag
from . import github_oauth
from .oauth import login_required, is_github_oauth_configured
from .utils import validate_and_sanitize_filename
from .scanner import scan_file_bytes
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
    if "user" in session:
        return redirect(url_for("main.dashboard"))
    return redirect(url_for("main.login"))


@main_bp.route("/login", methods=["GET", "POST"])
def login():
    oauth_enabled = is_github_oauth_configured()
    local_auth_enabled = current_app.config["LOCAL_AUTH_ENABLED"] and not oauth_enabled
    if request.method == "POST" and local_auth_enabled:
        username = request.form.get("username", "dev_user").strip()
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", username):
            flash("Use 1-64 letters, numbers, dots, underscores, or hyphens.", "error")
            return redirect(url_for("main.login"))
        session.clear()
        session["user"] = {"id": "local_dev_user", "login": username}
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
    redirect_uri = url_for("main.authorize", _external=True)
    return github_oauth.github.authorize_redirect(redirect_uri)


@main_bp.route("/authorize")
def authorize():
    token = github_oauth.github.authorize_access_token()
    resp = github_oauth.github.get("user", token=token)
    profile = resp.json()
    session.clear()
    session["user"] = {"id": str(profile["id"]), "login": profile["login"]}
    return redirect(url_for("main.dashboard"))


@main_bp.route("/logout")
def logout():
    user = session.get("user")
    if user:
        # Auto clean-up decrypted files on logout (Spec To-Do #3)
        _, dec_dir = _user_dirs(user["id"])
        for fname in os.listdir(dec_dir):
            os.remove(os.path.join(dec_dir, fname))
    session.clear()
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
        "dashboard.html",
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

    # Pre-storage malware scan
    is_clean, scan_msg = scan_file_bytes(raw_bytes, result)
    if not is_clean:
        current_app.logger.warning(f"Upload blocked for user {request.current_user['id']}: {scan_msg}")
        return (jsonify({"error": scan_msg}), 400) if _is_api_request() else (flash(scan_msg, "error") or redirect(url_for("main.dashboard")))

    encrypted_data = encrypt_bytes(raw_bytes, password)
    up_dir, _ = _user_dirs(request.current_user["id"])
    save_path = os.path.join(up_dir, f"encrypted_{result}")

    with open(save_path, "wb") as f:
        f.write(encrypted_data)

    current_app.logger.info(f"User {request.current_user['id']} uploaded encrypted_{result} ({scan_msg})")
    msg = f"Uploaded and encrypted '{result}' ({scan_msg})."
    return (jsonify({"message": msg, "filename": result}), 201) if _is_api_request() else (flash(msg, "success") or redirect(url_for("main.dashboard")))


@main_bp.route("/file_retrieve/<filename>", methods=["POST"])
@login_required
def file_retrieve(filename):
    valid, safe_name = validate_and_sanitize_filename(filename)
    if not valid:
        return jsonify({"error": safe_name}), 400

    password = request.form.get("password") or (request.json or {}).get("password", "")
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
