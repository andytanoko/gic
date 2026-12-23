import os
import logging
from flask import Flask
from flask_wtf.csrf import CSRFProtect
from authlib.integrations.flask_client import OAuth
from dotenv import load_dotenv
from .logging_filter import SensitiveDataFilter

load_dotenv()

csrf = CSRFProtect()
github_oauth = OAuth()


def create_app():
    app = Flask(__name__, template_folder="../templates", static_folder="../static")
    app_environment = os.getenv("APP_ENV", "production").strip().lower()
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
    app.config["SESSION_COOKIE_SECURE"] = app_environment == "production"
    app.config["UPLOAD_FOLDER"] = os.path.abspath("app/upload_files")
    app.config["DECRYPTED_FOLDER"] = os.path.abspath("app/decrypted_file")

    os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)
    os.makedirs(app.config["DECRYPTED_FOLDER"], exist_ok=True)
    os.makedirs("logs", exist_ok=True)

    # Logging with sensitive token redaction
    handler = logging.FileHandler("logs/app.log")
    handler.addFilter(SensitiveDataFilter())
    handler.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(message)s"))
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
