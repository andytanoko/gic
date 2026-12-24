# Design: Secure File Storage

## Overview

This design covers the criteria in [requirements.md](requirements.md). Each section names the criteria it satisfies.

## Architecture

A single Flask process stores files on the local filesystem. There is no database.

| Component | Responsibility | Satisfies |
| --- | --- | --- |
| `app/__init__.py` | Configuration, OAuth registration, CSRF, cookie flags, CA bundle, size limit, security headers, log handler | 1.3, 1.6, 2.1, 3.3, 5.1-5.3, 6.2, 10.2-10.7 |
| `app/routes.py` | Login, GitHub redirect, logout, file operations, per-user directories | 1.1, 1.5, 3.4, 3.5, 7.1-7.5, 8.1-8.6, 12.1, 12.2 |
| `app/oauth.py` | Session or bearer-token authentication | 1.2, 1.4, 12.2 |
| `app/sessions.py` | In-memory, revocable session registry | 6.1, 6.3-6.5 |
| `app/encryption.py`, `app/auth.py` | AES-256-GCM and PBKDF2 key derivation | 4.1-4.6 |
| `app/utils.py` | Filename checks, extension allowlist, `csrf_token` header handling | 3.1, 3.2, 13.3, 13.7 |
| `app/logging_filter.py` | Log format and redaction of tokens and passwords | 9.3 |
| `app/templates`, `app/static` | Browser interface | 9.4-9.6, 12.1 |
| `misc/command_line_operator.py` | Command-line client | 2.2, 2.3, 13.2 |
| `Dockerfile`, `docker-compose.yaml` | Container deployment | 11.1-11.6 |
| `.github/workflows/ci.yml` | Tests and scans on Python 3.9.5 and 3.15.3 | 10.1 |

`app/sessions.py` is not in the PDF's folder tree. It exists because of decision D1.

## Data and interfaces

### Storage (8.1-8.5)

```text
app/upload_files/<github-user-id>/encrypted_<name>   salt (16) | nonce (12) | ciphertext and tag
app/decrypted_file/<github-user-id>/<name>           plaintext until delete or logout
logs/app.log
```

Both roots are resolved from the working directory, so the application must start from the project root.

### Routes (7.1-7.5)

| Method | Path | CSRF |
| --- | --- | --- |
| GET | `/csrf_token` | No |
| POST | `/file_upload` | Yes |
| POST | `/file_retrieve/<filename>` | Yes |
| GET | `/file_download/<filename>` | No |
| GET | `/file_list` | No |
| POST, DELETE | `/file_delete/<filename>` | Yes |
| POST | `/logout` | Yes |

The CSRF token is read from the `csrf_token` form field, or from the `X-CSRFToken`, `X-CSRF-Token`, or `csrf_token` header.

## Sign-in flow (1.1, 12.2)

1. An unauthenticated browser is sent to `/login/github` when OAuth is configured, and to `/login` otherwise.
2. If the request host differs from `FLASK_APP_URL`, it is redirected to that host first, so the OAuth state cookie and the callback share a host.
3. GitHub returns to `<FLASK_APP_URL>/authorize`, or to the request host when `FLASK_APP_URL` is unset.
4. Logout and failed sign-in go to `/login`, which shows the button. This avoids an immediate re-login.

## HTTPS and headers (2.3, 13.3, 13.7)

- On HTTPS, Flask-WTF also checks `Referer`. The CLI sends it; `curl` users pass `--referer`. The check stays enabled.
- The Werkzeug development server drops header names containing `_`. `run.py` uses `CsrfHeaderRequestHandler`, which keeps only `csrf_token`.
- Gunicorn drops them too. The compose file sets `--header-map dangerous`, which keeps all such headers. This is limited to local, loopback-only use. The image default does not set it.

## Cookies and configuration (6.2, 10.4-10.7)

- Unset or empty `APP_ENV` means production.
- Session cookies are `Secure` in production, except when `FLASK_APP_URL` is `http://` on `127.0.0.1`, `localhost`, or `::1`. Local login stays disabled in that case.
- `REQUESTS_CA_BUNDLE`, or else `SSL_CERT_PATH`, becomes the CA bundle for both GitHub clients. A missing file stops startup. TLS verification is never turned off.

## Container deployment (11.1-11.6)

| Item | Design |
| --- | --- |
| Image | `python:3.15.3-slim`, non-root user, `gunicorn` from `requirements-docker.txt` |
| Server | One worker with four threads, because sessions are in memory |
| Compose | Published on `127.0.0.1:5000` only, with `env_file: .env` |
| Volumes | `app/upload_files` and `logs`; decrypted files are not persisted |
| Build context | `.dockerignore` allows only the application code and requirement files |

## Error handling

| Condition | Result | Criteria |
| --- | --- | --- |
| Missing or invalid CSRF token, or missing `Referer` over HTTPS | 400 | 2.1, 2.3 |
| Unauthenticated | 401 for API clients, redirect for browsers | 1.2 |
| Wrong password or altered ciphertext | 403 for API clients | 4.4, 4.5 |
| Duplicate filename | 409 for API clients | 3.5 |
| Request over 16 MB | 413 | 3.3 |
| GitHub unavailable or invalid profile (bearer) | 503 or 502 | 1.4 |
| Cleanup failure at logout | Session revoked; failure shown and logged | 6.4, 8.6 |
| Configured certificate file missing | Startup error naming the variable | 10.6 |

## Testing strategy

- Automated: the 28 tests in the [test key](requirements.md#test-key).
- Checked by hand on 2026-12-24: container build and run, `curl` flows, startup with the PDF's `.env` variables, screenshots.
- Verified on 2026-12-24: a live GitHub sign-in, and the CI workflow on GitHub.
- The dependency audit in CI is non-blocking. On 2026-12-24 it was clean on Python 3.15.3. On 3.9.5, advisories remain for packages whose fixes need Python 3.10 or later, so `requirements.txt` pins Authlib, requests, and python-dotenv by Python version.
