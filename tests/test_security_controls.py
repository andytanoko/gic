import logging
import os
import tempfile
import unittest
from unittest.mock import patch

import requests

from app import create_app, github_oauth
from app.logging_filter import SensitiveDataFilter
from app.oauth import get_authenticated_user
from app.routes import _user_dirs

# Keeps the developer's .env settings out of the tests.
ISOLATED_SETTINGS = {"FLASK_APP_URL": "", "SSL_CERT_PATH": "", "REQUESTS_CA_BUNDLE": ""}


class SecurityControlsTests(unittest.TestCase):
    def setUp(self):
        env = patch.dict(os.environ, ISOLATED_SETTINGS)
        env.start()
        self.addCleanup(env.stop)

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

    def test_loopback_http_without_app_env_stays_in_production_mode(self):
        cases = {
            "http://127.0.0.1:5000": False,
            "http://files.example.com": True,
            "https://127.0.0.1:5000": True,
        }
        for url, secure in cases.items():
            with self.subTest(url=url), patch.dict(os.environ, {"FLASK_APP_URL": url}):
                app = self.create_test_app("")
                self.assertEqual(app.config["SESSION_COOKIE_SECURE"], secure)
                self.assertFalse(app.config["LOCAL_AUTH_ENABLED"])

    def test_configured_ca_bundle_is_used_for_github_calls(self):
        with tempfile.TemporaryDirectory() as directory:
            bundle = os.path.join(directory, "cacert.pem")
            open(bundle, "w").close()
            environment = {
                "APP_ENV": "development",
                "SECRET_KEY": "test",
                "SSL_CERT_PATH": bundle,
                "GITHUB_CLIENT_ID": "id",
                "GITHUB_CLIENT_SECRET": "secret",
            }
            verified_with = []

            def send(adapter, prepared, **kwargs):
                verified_with.append(kwargs["verify"])
                response = requests.Response()
                response.status_code = 401
                return response

            with patch.dict(os.environ, environment):
                app = create_app()
                with patch("requests.adapters.HTTPAdapter.send", send):
                    with app.test_request_context(headers={"Authorization": "Bearer token"}):
                        get_authenticated_user()
                        github_oauth.github.get("user", token={"access_token": "t", "token_type": "bearer"})
                self.assertEqual(github_oauth.github.client_id, "id")
            self.assertEqual(verified_with, [bundle, bundle])

    def test_missing_certificate_file_stops_startup(self):
        with patch.dict(os.environ, {"SSL_CERT_PATH": "no-such-cacert.pem"}):
            with self.assertRaisesRegex(RuntimeError, "SSL_CERT_PATH"):
                self.create_test_app("development")

    def test_logs_redact_tokens_and_passwords(self):
        record = logging.LogRecord(
            "app", logging.INFO, __file__, 1, "Authorization: Bearer %s password=%s", ("abc.def", "hunter2"), None
        )
        SensitiveDataFilter().filter(record)
        self.assertNotIn("abc.def", record.getMessage())
        self.assertNotIn("hunter2", record.getMessage())

if __name__ == "__main__":
    unittest.main()
