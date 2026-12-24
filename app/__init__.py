import os
import logging
from urllib.parse import urlsplit
from flask import Flask
from flask_wtf.csrf import CSRFProtect
from authlib.integrations.flask_client import OAuth
from dotenv import load_dotenv
from .logging_filter import LOG_FORMATTER, SensitiveDataFilter
from .sessions import SessionRegistry

load_dotenv()

csrf = CSRFProtect()
github_oauth = OAuth()


def _app_url():
    """Returns FLASK_APP_URL as a normalised (scheme, host[:port], hostname), or None."""
    url = os.getenv("FLASK_APP_URL", "").strip().rstrip("/")
    if not url:
        return None
    parts = urlsplit(url)
    if parts.scheme not in {"http", "https"} or not parts.hostname or parts.path or parts.query or parts.fragment:
        raise ValueError("FLASK_APP_URL must look like http(s)://host[:port].")
    default_port = ":80" if parts.scheme == "http" else ":443"
    return parts.scheme, parts.netloc.lower().removesuffix(default_port), parts.hostname


def _configure_ca_bundle():
    paths = {name: os.getenv(name, "").strip() for name in ("REQUESTS_CA_BUNDLE", "SSL_CERT_PATH")}
    for name, path in paths.items():
        if path and not os.path.exists(path):
            raise RuntimeError(f"{name} points to a missing file: {path}")
    bundle = paths["REQUESTS_CA_BUNDLE"] or paths["SSL_CERT_PATH"]
    if bundle:
        # Both the bearer-token lookup and the OAuth client read this variable through Requests.
        os.environ["REQUESTS_CA_BUNDLE"] = os.path.abspath(bundle)


def create_app():
    app = Flask(__name__)
    app_environment = os.getenv("APP_ENV", "").strip().lower() or "production"
    if app_environment not in {"development", "production"}:
        raise ValueError("APP_ENV must be 'development' or 'production'.")

    secret_key = os.getenv("SECRET_KEY", "").strip()
    if not secret_key:
        if app_environment != "development":
            raise RuntimeError("SECRET_KEY must be configured outside development.")
        secret_key = os.urandom(32).hex()
    elif app_environment == "production" and len(secret_key) < 32:
        raise RuntimeError("SECRET_KEY must be at least 32 characters in production.")

    app.config["APP_ENV"] = app_environment
    app.config["LOCAL_AUTH_ENABLED"] = app_environment == "development"
    app.config["SECRET_KEY"] = secret_key
    app.config["MAX_CONTENT_LENGTH"] = 16 * 1024 * 1024  # 16 MB limit
    app.config["SESSION_COOKIE_HTTPONLY"] = True
    app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
    app_url = _app_url()
    # A Secure cookie cannot work when the app is declared to be served over plain HTTP on this machine.
    loopback_http = bool(app_url) and app_url[0] == "http" and app_url[2] in {"127.0.0.1", "localhost", "::1"}
    app.config["SESSION_COOKIE_SECURE"] = app_environment == "production" and not loopback_http
    app.config["APP_URL"] = f"{app_url[0]}://{app_url[1]}" if app_url else ""
    app.config["WTF_CSRF_HEADERS"] = ["X-CSRFToken", "X-CSRF-Token", "csrf_token"]
    _configure_ca_bundle()
    app.extensions["auth_sessions"] = SessionRegistry()
    app.config["UPLOAD_FOLDER"] = os.path.abspath("app/upload_files")
    app.config["DECRYPTED_FOLDER"] = os.path.abspath("app/decrypted_file")

    os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)
    os.makedirs(app.config["DECRYPTED_FOLDER"], exist_ok=True)
    os.makedirs("logs", exist_ok=True)

    # Logging with sensitive token redaction
    handler = logging.FileHandler("logs/app.log")
    handler.addFilter(SensitiveDataFilter())
    handler.setFormatter(LOG_FORMATTER)
    app.logger.addHandler(handler)
    app.logger.setLevel(logging.INFO)

    csrf.init_app(app)
    github_oauth.init_app(app)

    if os.getenv("GITHUB_CLIENT_ID") and os.getenv("GITHUB_CLIENT_SECRET"):
        github_oauth.register(
            name="github",
            client_id=os.getenv("GITHUB_CLIENT_ID"),
            client_secret=os.getenv("GITHUB_CLIENT_SECRET"),
            access_token_url="https://github.com/login/oauth/access_token",
            authorize_url="https://github.com/login/oauth/authorize",
            api_base_url="https://api.github.com/",
            client_kwargs={"scope": "read:user"},
        )

    @app.after_request
    def apply_security_headers(response):
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline';"
        )
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        return response

    from .routes import main_bp
    app.register_blueprint(main_bp)

    return app
