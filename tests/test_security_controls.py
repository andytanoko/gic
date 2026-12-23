import os
import unittest
from unittest.mock import patch

from app import create_app
from app.oauth import get_authenticated_user
from app.routes import _user_dirs
from app.scanner import scan_file_bytes


class SecurityControlsTests(unittest.TestCase):
    def create_test_app(self, app_env, secret_key="test-secret-key-" + "x" * 48):
        environment = {
            "APP_ENV": app_env,
            "SECRET_KEY": secret_key,
            "GITHUB_CLIENT_ID": "",
            "GITHUB_CLIENT_SECRET": "",
        }
        with patch.dict(os.environ, environment):
            app = create_app()
        app.config["WTF_CSRF_ENABLED"] = False
        return app

    def test_production_requires_secret_and_disables_local_auth(self):
        with patch.dict(
            os.environ,
            {
                "APP_ENV": "production",
                "SECRET_KEY": "",
                "GITHUB_CLIENT_ID": "",
                "GITHUB_CLIENT_SECRET": "",
            },
        ):
            with self.assertRaises(RuntimeError):
                create_app()

        app = self.create_test_app("production")
        self.assertTrue(app.config["SESSION_COOKIE_SECURE"])
        self.assertFalse(app.config["LOCAL_AUTH_ENABLED"])

        with app.test_client() as client:
            response = client.post("/login", data={"username": "attacker"})
            self.assertEqual(response.status_code, 403)
            with client.session_transaction() as session:
                self.assertNotIn("user", session)

    def test_development_login_uses_fixed_storage_identity(self):
        app = self.create_test_app("development", secret_key="")
        self.assertFalse(app.config["SESSION_COOKIE_SECURE"])

        with patch("app.routes.is_github_oauth_configured", return_value=False):
            with app.test_client() as client:
                response = client.post("/login", data={"username": "dev_user"})
                self.assertEqual(response.status_code, 302)
                with client.session_transaction() as session:
                    self.assertEqual(session["user"]["id"], "local_dev_user")
                    self.assertEqual(session["user"]["login"], "dev_user")

        with app.app_context():
            with self.assertRaises(ValueError):
                _user_dirs("../outside")

    def test_development_bearer_token_is_rejected_in_production(self):
        app = self.create_test_app("production")
        with app.test_request_context(
            headers={"Authorization": "Bearer dev-local-token"}
        ):
            self.assertIsNone(get_authenticated_user())

    def test_development_bearer_token_uses_fixed_identity(self):
        app = self.create_test_app("development", secret_key="")
        with patch("app.oauth.is_github_oauth_configured", return_value=False):
            with app.test_request_context(
                headers={"Authorization": "Bearer dev-local-token"}
            ):
                user = get_authenticated_user()

        self.assertEqual(user["id"], "local_dev_user")

    def test_scanner_rejects_upload_when_clamav_is_unavailable(self):
        with patch("app.scanner.socket.create_connection", side_effect=OSError):
            is_clean, message = scan_file_bytes(b"ordinary file contents", "file.txt")

        self.assertFalse(is_clean)
        self.assertIn("unavailable", message.lower())

    def test_scanner_accepts_explicit_clamav_clean_response(self):
        with patch("app.scanner.socket.create_connection") as connection:
            connection.return_value.__enter__.return_value.recv.return_value = b"stream: OK\0"
            is_clean, message = scan_file_bytes(b"ordinary file contents", "file.txt")

        self.assertTrue(is_clean)
        self.assertIn("ClamAV verified", message)

    def test_scanner_rejects_inconclusive_clamav_response(self):
        with patch("app.scanner.socket.create_connection") as connection:
            connection.return_value.__enter__.return_value.recv.return_value = b"stream: NOT OK"
            is_clean, message = scan_file_bytes(b"ordinary file contents", "file.txt")

        self.assertFalse(is_clean)
        self.assertIn("inconclusive", message.lower())


if __name__ == "__main__":
    unittest.main()
