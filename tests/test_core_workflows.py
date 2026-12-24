import io
import os
import re
import tempfile
import threading
import unittest
import warnings
from contextlib import redirect_stdout
from unittest.mock import Mock, patch

import requests
from werkzeug.serving import make_server

from app import create_app
from app.utils import CsrfHeaderRequestHandler
from misc.command_line_operator import SSFSClient


class CoreWorkflowTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        env = patch.dict(os.environ, {
            "APP_ENV": "development",
            "SECRET_KEY": "test-key-not-used-in-production",
            "GITHUB_CLIENT_ID": "",
            "GITHUB_CLIENT_SECRET": "",
            "FLASK_APP_URL": "",
            "SSL_CERT_PATH": "",
            "REQUESTS_CA_BUNDLE": "",
        })
        env.start()
        self.addCleanup(env.stop)
        self.app = create_app()
        self.app.config.update(
            TESTING=True,
            UPLOAD_FOLDER=os.path.join(self.directory.name, "uploads"),
            DECRYPTED_FOLDER=os.path.join(self.directory.name, "decrypted"),
        )

    def login(self, client):
        response = client.get("/login")
        self.assertEqual(response.status_code, 200)
        token = re.search(rb'name="csrf_token" value="([^"]+)"', response.data).group(1).decode()
        return client.post("/login", data={"username": "dev_user", "csrf_token": token})

    def test_logout_revokes_cookie_and_requires_csrf(self):
        client = self.app.test_client()
        response = self.login(client)
        self.assertEqual(response.status_code, 302)
        old_cookie = client.get_cookie("session").value
        self.assertEqual(client.post("/logout").status_code, 400)
        self.assertEqual(client.get("/dashboard").status_code, 200)
        token = client.get("/csrf_token").get_json()["csrf_token"]
        self.assertEqual(client.post("/logout", headers={"X-CSRFToken": token}).status_code, 302)
        replay = self.app.test_client()
        replay.set_cookie("session", old_cookie)
        self.assertEqual(replay.get("/dashboard").status_code, 302)

    def test_restart_invalidates_existing_cookie(self):
        client = self.app.test_client()
        self.assertEqual(self.login(client).status_code, 302)
        old_cookie = client.get_cookie("session").value
        restarted_app = create_app()
        restarted_app.config["TESTING"] = True
        replay = restarted_app.test_client()
        replay.set_cookie("session", old_cookie)
        self.assertEqual(replay.get("/dashboard").status_code, 302)

    def test_logout_reports_cleanup_failure_and_still_revokes_session(self):
        client = self.app.test_client()
        self.assertEqual(self.login(client).status_code, 302)
        old_cookie = client.get_cookie("session").value
        token = client.get("/csrf_token").get_json()["csrf_token"]
        staged = os.path.join(self.app.config["DECRYPTED_FOLDER"], "local_dev_user")
        os.makedirs(staged, exist_ok=True)
        with open(os.path.join(staged, "test.txt"), "wb") as file:
            file.write(b"test")
        with patch("app.routes.os.remove", side_effect=PermissionError("blocked")):
            response = client.post("/logout", headers={"X-CSRFToken": token}, follow_redirects=True)
        self.assertIn(b"some decrypted files could not be removed", response.data)
        replay = self.app.test_client()
        replay.set_cookie("session", old_cookie)
        self.assertEqual(replay.get("/dashboard").status_code, 302)

    def test_bearer_auth_uses_github_user_api(self):
        response = Mock(status_code=200)
        response.json.return_value = {"id": 123, "login": "alice"}
        with patch("app.oauth.requests.get", return_value=response) as github:
            result = self.app.test_client().get(
                "/file_list", headers={"Authorization": "Bearer example-token"}
            )
        self.assertEqual(result.status_code, 200)
        self.assertEqual(github.call_args.args[0], "https://api.github.com/user")
        self.assertEqual(github.call_args.kwargs["timeout"], 5)

    def test_github_outage_is_not_reported_as_invalid_credentials(self):
        with patch("app.oauth.requests.get", side_effect=requests.Timeout):
            result = self.app.test_client().get(
                "/file_list", headers={"Authorization": "Bearer example-token"}
            )
        self.assertEqual(result.status_code, 503)

    def test_oauth_callback_establishes_a_revocable_session(self):
        remote = Mock()
        remote.authorize_access_token.return_value = {"access_token": "test-token"}
        remote.get.return_value.json.return_value = {"id": 123, "login": "alice"}
        with patch("app.routes.github_oauth.github", remote, create=True):
            client = self.app.test_client()
            self.assertEqual(client.get("/authorize").status_code, 302)
            self.assertEqual(client.get("/dashboard").status_code, 200)
            with client.session_transaction() as session:
                self.assertEqual(session["user"], {"id": "123", "login": "alice"})

    def test_invalid_oauth_profile_does_not_log_in(self):
        remote = Mock()
        remote.get.return_value.json.return_value = {"login": "alice"}
        with patch("app.routes.github_oauth.github", remote, create=True):
            client = self.app.test_client()
            self.assertEqual(client.get("/authorize").status_code, 302)
            with client.session_transaction() as session:
                self.assertNotIn("user", session)

    def test_file_flow_collision_and_user_isolation(self):
        def github_profile(url, headers, timeout):
            response = Mock(status_code=200)
            user_id = 1 if headers["Authorization"].endswith("user-one") else 2
            response.json.return_value = {"id": user_id, "login": f"user-{user_id}"}
            return response

        with patch("app.oauth.requests.get", side_effect=github_profile):
            one = self.app.test_client()
            auth_one = {"Authorization": "Bearer user-one"}
            token = one.get("/csrf_token", headers=auth_one).get_json()["csrf_token"]
            headers = {**auth_one, "X-CSRFToken": token}

            def upload(content):
                return one.post(
                    "/file_upload",
                    headers=headers,
                    data={"file": (io.BytesIO(content), "example.txt"), "password": "secret"},
                )

            self.assertEqual(upload(b"original").status_code, 201)
            self.assertEqual(upload(b"replacement").status_code, 409)
            self.assertEqual(
                one.post("/file_retrieve/example.txt", headers=headers, data={"password": "wrong"}).status_code,
                403,
            )
            self.assertEqual(
                one.post("/file_retrieve/example.txt", headers=headers, json=[]).status_code,
                400,
            )
            self.assertEqual(
                one.post("/file_retrieve/example.txt", headers=headers, data={"password": "secret"}).status_code,
                200,
            )
            downloaded = one.get("/file_download/example.txt", headers=auth_one)
            self.assertEqual(downloaded.data, b"original")
            downloaded.close()
            two = self.app.test_client()
            auth_two = {"Authorization": "Bearer user-two"}
            self.assertEqual(two.get("/file_list", headers=auth_two).get_json()["encrypted_files"], [])
            self.assertEqual(two.get("/file_download/example.txt", headers=auth_two).status_code, 404)
            self.assertEqual(one.delete("/file_delete/example.txt", headers=auth_one).status_code, 400)
            self.assertEqual(one.delete("/file_delete/example.txt", headers=headers).status_code, 200)

    def test_upload_succeeds_without_scanner_and_reports_todo(self):
        client = self.app.test_client()
        auth = {"Authorization": "Bearer dev-local-token"}
        token = client.get("/csrf_token", headers=auth).get_json()["csrf_token"]
        with self.assertLogs(self.app.logger, level="WARNING") as logs:
            with patch("socket.create_connection", side_effect=AssertionError("unexpected scanner connection")):
                response = client.post(
                    "/file_upload",
                    headers={**auth, "X-CSRFToken": token},
                    data={"file": (io.BytesIO(b"data"), "example.txt"), "password": "secret"},
                )
        self.assertEqual(response.status_code, 201)
        self.assertIn("TODO: Malware scanning is not implemented", logs.output[0])
        self.assertIn("file was not scanned", response.get_json()["message"])
        self.assertEqual(client.get("/file_list", headers=auth).get_json()["encrypted_files"], ["example.txt"])

    def test_browser_warns_uploaded_files_are_not_scanned(self):
        client = self.app.test_client()
        self.assertEqual(self.login(client).status_code, 302)
        dashboard = client.get("/dashboard")
        self.assertIn(b"uploaded files are not scanned", dashboard.data)
        stylesheet = client.get("/static/css/styles.css")
        self.assertEqual(stylesheet.status_code, 200)
        self.assertIn(b".card", stylesheet.data)
        stylesheet.close()
        token = client.get("/csrf_token").get_json()["csrf_token"]
        response = client.post(
            "/file_upload",
            headers={"X-CSRFToken": token},
            data={"file": (io.BytesIO(b"data"), "example.txt"), "password": "secret"},
            follow_redirects=True,
        )
        self.assertIn(b"file was not scanned", response.data)
        self.assertIn(b"/file_retrieve/example.txt", response.data)
        self.assertIn(b"/file_delete/example.txt", response.data)
        response = client.post(
            "/file_retrieve/example.txt",
            headers={"X-CSRFToken": token},
            data={"password": "secret"},
            follow_redirects=True,
        )
        self.assertIn(b"/file_download/example.txt", response.data)
        downloaded = client.get("/file_download/example.txt")
        self.assertEqual(downloaded.data, b"data")
        downloaded.close()
        response = client.post("/file_delete/example.txt", data={"csrf_token": token}, follow_redirects=True)
        self.assertIn(b"No encrypted files stored yet", response.data)

    def test_cli_file_operations(self):
        self.run_cli_file_operations("http")

    def test_cli_file_operations_over_https(self):
        self.run_cli_file_operations("https")

    def run_cli_file_operations(self, scheme):
        client = SSFSClient(self.start_server(scheme), "dev-local-token")
        client.session.verify = False
        warnings.filterwarnings("ignore", message="Unverified HTTPS request")
        filename = os.path.join(self.directory.name, "cli.txt")
        output = os.path.join(self.directory.name, "downloaded.txt")
        with open(filename, "wb") as file:
            file.write(b"cli content")
        with redirect_stdout(io.StringIO()):
            client.upload(filename, "secret")
            client.list_files()
            client.retrieve("cli.txt", "secret")
            client.download("cli.txt", output)
            client.delete("cli.txt")
            with self.assertRaises(requests.HTTPError):
                client.download("cli.txt", output)
        with open(output, "rb") as file:
            self.assertEqual(file.read(), b"cli content")

    def bearer_client(self):
        client = self.app.test_client()
        auth = {"Authorization": "Bearer dev-local-token"}
        token = client.get("/csrf_token", headers=auth).get_json()["csrf_token"]
        return client, {**auth, "X-CSRFToken": token}

    def upload(self, client, headers, name, content=b"data"):
        return client.post(
            "/file_upload",
            headers=headers,
            data={"file": (io.BytesIO(content), name), "password": "secret"},
        )

    def test_anonymous_requests_are_denied(self):
        client = self.app.test_client()
        self.assertEqual(client.get("/file_list", headers={"Accept": "application/json"}).status_code, 401)
        self.assertEqual(client.get("/dashboard").location, "/login")
        with patch("app.oauth.is_github_oauth_configured", return_value=True):
            self.assertEqual(client.get("/dashboard").location, "/login/github")
            self.assertEqual(client.get("/", follow_redirects=False).location, "/dashboard")

    def test_github_login_uses_configured_app_url(self):
        self.app.config["APP_URL"] = "http://127.0.0.1:5000"
        remote = Mock()
        remote.authorize_redirect.return_value = "redirected"
        with patch("app.routes.is_github_oauth_configured", return_value=True), \
                patch("app.routes.github_oauth.github", remote, create=True):
            client = self.app.test_client()
            other_host = client.get("/login/github", base_url="http://localhost:5000")
            self.assertEqual(other_host.location, "http://127.0.0.1:5000/login/github")
            client.get("/login/github", base_url="http://127.0.0.1:5000")
        remote.authorize_redirect.assert_called_once_with("http://127.0.0.1:5000/authorize")

    def start_server(self, scheme="http", **options):
        server = make_server(
            "127.0.0.1", 0, self.app, ssl_context="adhoc" if scheme == "https" else None, **options
        )
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(thread.join)
        self.addCleanup(server.shutdown)
        return f"{scheme}://127.0.0.1:{server.server_port}"

    def test_pdf_csrf_token_header_is_accepted(self):
        url = self.start_server(request_handler=CsrfHeaderRequestHandler)
        client = requests.Session()
        client.headers["Authorization"] = "Bearer dev-local-token"
        token = client.get(f"{url}/csrf_token").json()["csrf_token"]
        upload = client.post(
            f"{url}/file_upload",
            headers={"csrf_token": token},
            files={"file": ("example.txt", b"data")},
            data={"password": "secret"},
        )
        self.assertEqual(upload.status_code, 201)
        deleted = client.delete(f"{url}/file_delete/example.txt", headers={"csrf_token": token})
        self.assertEqual(deleted.status_code, 200)

    def test_unsafe_uploads_are_rejected_or_sanitized(self):
        client, headers = self.bearer_client()
        self.assertEqual(self.upload(client, headers, "tool.exe").status_code, 400)
        self.assertEqual(self.upload(client, headers, "large.txt", b"x" * (16 * 1024 * 1024)).status_code, 413)
        self.assertEqual(self.upload(client, headers, "../../outside.txt").get_json()["filename"], "outside.txt")
        stored = os.path.join(self.app.config["UPLOAD_FOLDER"], "local_dev_user")
        self.assertEqual(os.listdir(stored), ["encrypted_outside.txt"])

    def test_altered_ciphertext_produces_no_plaintext(self):
        client, headers = self.bearer_client()
        self.assertEqual(self.upload(client, headers, "example.txt").status_code, 201)
        path = os.path.join(self.app.config["UPLOAD_FOLDER"], "local_dev_user", "encrypted_example.txt")
        with open(path, "r+b") as file:
            blob = bytearray(file.read())
            blob[-1] ^= 1
            file.seek(0)
            file.write(blob)
        response = client.post("/file_retrieve/example.txt", headers=headers, data={"password": "secret"})
        self.assertEqual(response.status_code, 403)
        self.assertEqual(client.get("/file_download/example.txt", headers=headers).status_code, 404)

    def test_security_headers_and_httponly_cookie(self):
        response = self.app.test_client().get("/login")
        self.assertIn("default-src 'self'", response.headers["Content-Security-Policy"])
        self.assertIn("max-age=", response.headers["Strict-Transport-Security"])
        self.assertEqual(response.headers["X-Content-Type-Options"], "nosniff")
        self.assertIn("HttpOnly", response.headers["Set-Cookie"])

    def test_new_login_revokes_the_previous_session(self):
        client = self.app.test_client()
        self.assertEqual(self.login(client).status_code, 302)
        first_cookie = client.get_cookie("session").value
        token = client.get("/csrf_token").get_json()["csrf_token"]
        client.post("/login", data={"username": "dev_user", "csrf_token": token})
        self.assertNotEqual(client.get_cookie("session").value, first_cookie)
        replay = self.app.test_client()
        replay.set_cookie("session", first_cookie)
        self.assertEqual(replay.get("/dashboard").status_code, 302)

    def test_default_storage_layout_and_logout_cleanup(self):
        previous = os.getcwd()
        os.chdir(self.directory.name)
        self.addCleanup(os.chdir, previous)
        app = create_app()
        app.config["TESTING"] = True

        def close_logs():
            for handler in list(app.logger.handlers):
                if getattr(handler, "baseFilename", "").startswith(os.getcwd()):
                    app.logger.removeHandler(handler)
                    handler.close()

        self.addCleanup(close_logs)
        self.app = app
        client, headers = self.bearer_client()
        self.assertEqual(self.upload(client, headers, "example.txt", b"plain text").status_code, 201)
        client.post("/file_retrieve/example.txt", headers=headers, data={"password": "secret"})
        encrypted = os.path.join("app", "upload_files", "local_dev_user", "encrypted_example.txt")
        decrypted = os.path.join("app", "decrypted_file", "local_dev_user", "example.txt")
        with open(encrypted, "rb") as file:
            self.assertNotIn(b"plain text", file.read())
        self.assertTrue(os.path.isfile(decrypted))
        self.assertTrue(os.path.isfile(os.path.join("logs", "app.log")))
        self.assertEqual(
            client.get("/file_list", headers=headers).get_json(),
            {"encrypted_files": ["example.txt"], "decrypted_files": ["example.txt"]},
        )
        self.assertEqual(client.post("/logout", headers=headers).status_code, 302)
        self.assertFalse(os.path.exists(decrypted))
        self.assertTrue(os.path.exists(encrypted))


if __name__ == "__main__":
    unittest.main()
