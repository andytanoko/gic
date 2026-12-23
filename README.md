# Secure File Storage System

A Flask application for uploading files, scanning them before storage, encrypting them with a password, and retrieving them later. It provides a browser interface and a small command-line client.

## Features

- AES-256-GCM file encryption with a random salt and nonce; the encryption key is derived from the file password using PBKDF2-HMAC-SHA256.
- Upload scanning with a local ClamAV daemon. The built-in scanner rejects known EICAR and executable signatures, and uploads are rejected if ClamAV is unavailable or returns an inconclusive result.
- GitHub OAuth login, or local development login when `APP_ENV=development` and GitHub OAuth credentials are not configured.
- Per-user encrypted storage and decrypted staging directories. Decrypted files are removed when the user logs out.
- A command-line client for uploading, retrieving, downloading, listing, and deleting files.

## Requirements

- Python 3.8 or later
- Dependencies listed in `requirements.txt`
- ClamAV with `clamd` listening on `127.0.0.1:3310` to accept file uploads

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

### Local development login

Leave `GITHUB_CLIENT_ID` and `GITHUB_CLIENT_SECRET` blank in `.env`. With `APP_ENV=development`, start the app and use the local development login form:

```sh
python run.py
```

Open <http://127.0.0.1:5000/>.

Local development login is a shared development identity; the entered username is only a display name.

### GitHub OAuth login

Create a GitHub OAuth App and set its authorization callback URL to:

```text
http://127.0.0.1:5000/authorize
```

Set `GITHUB_CLIENT_ID` and `GITHUB_CLIENT_SECRET` in `.env`, then run `python run.py`. For local HTTP testing, use `APP_ENV=development`; use the same hostname (`127.0.0.1` or `localhost`) that is registered in the OAuth App callback URL when opening the application.

For deployment, set `APP_ENV=production`, configure a strong `SECRET_KEY` that is stable across all application workers, and serve the app over HTTPS. Production mode disables local authentication and marks session cookies `Secure`.

## Using the web app

1. Sign in.
2. Upload a file and choose an encryption password. Files are scanned before encryption and storage.
3. Enter the same password to decrypt a stored file.
4. Download the decrypted file from the staging area. Logging out purges decrypted staging files; encrypted files remain stored.

The maximum upload size is 16 MB. Encrypted files are stored under `app/upload_files/<user-id>/`; decrypted staging files are under `app/decrypted_file/<user-id>/`.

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
