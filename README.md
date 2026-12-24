# Secure File Storage System

A Flask application for uploading files, encrypting them with a password, and retrieving them later. It provides a browser interface and a small command-line client.

The source requirements are in `SFSD README.pdf`, which is kept outside this repository. The sections below distinguish current behavior from the document's To-Dos.

## Features

- AES-256-GCM file encryption with a random salt and nonce; the encryption key is derived from the file password using PBKDF2-HMAC-SHA256.
- **TODO: Malware scanning.** Uploaded files are not scanned. Do not rely on this application to detect malware.
- GitHub OAuth login, or local development login when `APP_ENV=development` and GitHub OAuth credentials are not configured.
- Per-user encrypted storage and decrypted staging directories. Decrypted files are removed when the user logs out.
- A command-line client for uploading, retrieving, downloading, listing, and deleting files.

## Security considerations

- GitHub OAuth protects file operations in production. Local development login is available only in development mode when GitHub OAuth is not configured.
- CSRF protection applies to state-changing requests. Uploaded filenames are sanitized with Werkzeug's `secure_filename` and checked against the configured extension allowlist.
- Responses include Content Security Policy, HTTP Strict Transport Security, and `X-Content-Type-Options` headers. Production session cookies are `Secure` and `HttpOnly`.
- **Malware scanning is not implemented.** The application warns when accepting an upload but does not check it for malware. Do not treat uploaded files as safe or deploy this as a malware-protected file service.

## Requirements

- The source requirements specify Python 3.9.5 or later. CI is configured to test Python 3.9.5 and 3.15.3; intermediate versions are not covered by CI. Python 3.9 is end-of-life and no longer receives security fixes.
- Dependencies listed in `requirements.txt`. Use Python 3.10 or later where you can: the newest security fixes for Authlib, requests, and python-dotenv do not support 3.9, so Python 3.9 installs older versions with known advisories.

## Project layout

The application code, templates, and static assets are under `app/`:

```text
app/
  __init__.py
  routes.py
  encryption.py
  utils.py
  oauth.py
  logging_filter.py
  auth.py
  sessions.py
  templates/
    layout.html
    login.html
    secure_file_storage.html
    file_upload.html
    file_retrieve.html
    file_download.html
    file_list.html
    file_delete.html
  static/
    css/styles.css
    js/file_upload.js
    js/file_retrieve.js
    js/file_download.js
    js/file_list.js
    js/file_delete.js
  upload_files/
  decrypted_file/
logs/
run.py
```

The operation templates are included in the dashboard; the JavaScript files are placeholders because the current forms work without JavaScript. User storage directories and logs are created at runtime and are not committed.

## Setup

Create and activate a virtual environment, then install the dependencies.

**Windows PowerShell**

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
Copy-Item .env.example .env
```

**macOS / Linux**

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
cp .env.example .env
```

For local development, set `APP_ENV=development` in `.env`. Set `SECRET_KEY` to a strong, random value. To generate one:

```sh
python -c "import secrets; print(secrets.token_hex(32))"
```

The application loads `.env` at startup. Keep it private and do not commit it.

| Variable | Purpose |
| --- | --- |
| `APP_ENV` | `development` or `production`; unset means production. |
| `SECRET_KEY` | Flask session secret; at least 32 characters in production. |
| `GITHUB_CLIENT_ID` | GitHub OAuth App client ID. |
| `GITHUB_CLIENT_SECRET` | GitHub OAuth App client secret. |
| `FLASK_APP_URL` | Address users open, such as `http://127.0.0.1:5000`. The OAuth callback is `<FLASK_APP_URL>/authorize`. |
| `SSL_CERT_PATH` | Optional CA bundle used to verify HTTPS calls to GitHub. |
| `REQUESTS_CA_BUNDLE` | Same purpose; takes precedence over `SSL_CERT_PATH`. |
| `ALLOWED_EXTENSIONS` | Comma-separated upload extension allowlist. |

### Certificates

You only need the certificate settings if your network requires a custom CA, such as behind a TLS-inspecting proxy. Put the PEM bundle at `cacert.pem` in the project root (it is ignored by Git), then set `SSL_CERT_PATH=cacert.pem`. The application refuses to start if a configured certificate file is missing. A CA bundle does not make the server serve HTTPS.

### Local development login

Leave `GITHUB_CLIENT_ID` and `GITHUB_CLIENT_SECRET` blank in `.env`. With `APP_ENV=development`, start the app and use the local development login form:

```sh
python run.py
```

Open <http://127.0.0.1:5000/>.

Local development login is a shared development identity; the entered username is only a display name.

### GitHub OAuth login

Create a GitHub OAuth App and set its authorization callback URL to `<FLASK_APP_URL>/authorize`, for example:

```text
http://127.0.0.1:5000/authorize
```

Set `GITHUB_CLIENT_ID` and `GITHUB_CLIENT_SECRET` in `.env`, then run `python run.py`. Opening the application redirects you to GitHub. `127.0.0.1` and `localhost` are different hosts to GitHub, so `FLASK_APP_URL` must match the registered callback URL.

For deployment, set `APP_ENV=production`, set `FLASK_APP_URL` to your HTTPS address, configure a stable strong `SECRET_KEY`, and serve the app over HTTPS. Production mode disables local authentication and marks session cookies `Secure`, except when `FLASK_APP_URL` is a plain `http://` address on `127.0.0.1` or `localhost`. A reverse proxy must pass the original `Host` header through, or the sign-in redirect loops.

Authenticated browser sessions use an in-memory registry so logout revokes the session. Run exactly one application process: multiple workers or instances do not share session state. Restarting the process signs all users out.

## Run with Docker

Create `.env` first, then:

```sh
docker compose up --build
```

Open <http://127.0.0.1:5000/>. The port is published on this machine only. Encrypted uploads and logs are kept in named volumes; decrypted files are not kept when the container is recreated.

- To use certificates, uncomment the `cacert.pem` volume line in [docker-compose.yaml](./docker-compose.yaml).
- The compose file lets gunicorn accept headers containing underscores, so the `csrf_token` header works locally. Remove that setting before putting the container behind a proxy or on a network; clients then use `X-CSRFToken`.

## Using the web app

[Step-by-step instructions with screenshots](./misc/screenshots/README.md).

1. Sign in.
2. Upload a file and choose an encryption password. The file is not scanned for malware.
3. Enter the same password to decrypt a stored file.
4. Download the decrypted file from the staging area. Logging out purges decrypted staging files; encrypted files remain stored.

The maximum request size is 16 MB, including multipart upload overhead. The default allowed extensions are `txt`, `pdf`, `png`, `jpg`, `jpeg`, `csv`, `json`, `md`, and `zip`; configure them with `ALLOWED_EXTENSIONS`.

### File handling and storage

- Encrypted uploads are stored under `app/upload_files/<user-id>/` as `encrypted_<sanitized-filename>`.
- Retrieval decrypts an encrypted file into `app/decrypted_file/<user-id>/` for download. Use the sanitized filename without the `encrypted_` prefix for retrieval, download, and deletion.
- Listing shows the current user's encrypted and staged files. Deletion removes the encrypted file and any staged copy.
- Logout removes staged files; encrypted files remain. If cleanup fails, the application reports the failure.
- An upload is rejected if the sanitized filename already exists; delete the existing file first to replace it.

The PDF's folder tree calls the staging directory `decrypted_file`; a later storage example uses `decrypted_files`. This implementation follows the folder tree and uses `app/decrypted_file/`.

## Command-line client

Run commands from the project root. The client defaults to `http://127.0.0.1:5000` and the `dev-local-token`, which is accepted only when `APP_ENV=development` and GitHub OAuth is not configured.

```sh
python misc/command_line_operator.py list
python misc/command_line_operator.py upload path/to/file.txt --password "file password"
python misc/command_line_operator.py retrieve file.txt --password "file password"
python misc/command_line_operator.py download file.txt --output path/to/file.txt
python misc/command_line_operator.py delete file.txt
```

Use `--url` to select another server URL and `--token` to override the default token.
For GitHub authentication, supply a valid GitHub token with `--token`. State-changing commands obtain a CSRF token and retain its session cookie automatically. Passwords passed on the command line may be visible in shell history or process listings.

## HTTP API

Authenticate with a browser session or an `Authorization: Bearer <token>` header. For `POST` and `DELETE` requests, first call `GET /csrf_token` with the same authentication and keep the session cookie; send the returned value in the `X-CSRFToken` header. The `csrf_token` header from the PDF also works.

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/csrf_token` | Obtain a session-bound CSRF token. |
| POST | `/file_upload` | Upload multipart fields `file` and `password`. |
| POST | `/file_retrieve/<filename>` | Decrypt using a form or JSON `password`. |
| GET | `/file_download/<filename>` | Download a decrypted file. |
| GET | `/file_list` | List the caller's encrypted and staged files. |
| POST or DELETE | `/file_delete/<filename>` | Delete the caller's encrypted and staged copies. |
| POST | `/logout` | Revoke the browser session and purge staged files. |

### curl examples

Upload and retrieve need the file password, and retrieve is a `POST`; the PDF's examples omit these.

```sh
AUTH="Authorization: Bearer YOUR_GITHUB_OAUTH_TOKEN"
URL=http://127.0.0.1:5000

curl -c cookie.txt -b cookie.txt -H "$AUTH" $URL/csrf_token     # copy the csrf_token value

curl -b cookie.txt -X POST   -H "$AUTH" -H "csrf_token: TOKEN" -F "file=@test.txt" -F "password=PASSWORD" $URL/file_upload
curl -b cookie.txt -X POST   -H "$AUTH" -H "csrf_token: TOKEN" -d "password=PASSWORD" $URL/file_retrieve/test.txt
curl -b cookie.txt           -H "$AUTH" $URL/file_download/test.txt -o test.txt
curl -b cookie.txt           -H "$AUTH" $URL/file_list
curl -b cookie.txt -X DELETE -H "$AUTH" -H "csrf_token: TOKEN" $URL/file_delete/test.txt
```

Over HTTPS, add `--referer https://your-host/` to every `POST` and `DELETE`, or the server rejects it.

## To-Do from the source document

See [todo.md](./todo.md) for future work identified in the PDF.
