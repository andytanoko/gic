# Requirements: Secure File Storage

## Introduction

This specification traces each acceptance criterion to `SFSD README.pdf`, which is kept outside this repository. Items the PDF marks as To-Do are excluded. Design is in [design.md](design.md) and work items are in [tasks.md](tasks.md).

## How to read the tables

**Source** uses the line numbers printed in the PDF (`L12`), with the page (`p1`).

- `D1`-`D10`: a project decision, listed below.
- `Derived`: needed to meet the cited lines, but not stated in the PDF.
- `Impl`: existing behavior that the PDF does not ask for.

**Status**

| Status | Meaning |
| --- | --- |
| Done | Implemented and exercised by an automated test. |
| Checked | Implemented and verified by hand on 2026-12-24; no automated test. |
| Untested | Implemented according to code review only. |
| Partial | Only part of the criterion is met. |
| Accepted | Differs from the PDF by decision. |
| Gap | Not implemented. |

**Evidence** names tests by the keys in [Test key](#test-key). GitHub calls in tests are mocked.

## Project decisions

| ID | Decision | Affects PDF |
| --- | --- | --- |
| D1 | Browser sessions are held in memory. No database. | L43 |
| D2 | An upload with an existing filename is rejected, not overwritten. | L19 |
| D3 | Malware scanning and ClamAV are not implemented. Uploads only warn that files are not scanned. | L15, L41 |
| D4 | The folder tree governs names: `app/decrypted_file`, not `decrypted_files`. | L49-L82, L187 |
| D5 | PDF To-Do items are excluded from these specs. | L15, L41, L194-L202 |
| D6 | CI tests Python 3.9.5 and 3.15.3. | L85 |
| D7 | `SSL_CERT_PATH` is a CA bundle for outbound HTTPS calls. The operator supplies `cacert.pem`. | L100, L104 |
| D8 | With OAuth configured, opening the application goes straight to GitHub. | L114 |
| D9 | The `csrf_token` header is accepted. Upload and retrieve still require a password, and retrieve stays POST. | L127, L133, L151 |
| D10 | The five JavaScript files remain intentional placeholders. | L68-L73 |

## Requirements

### Requirement 1: User authentication

**User story:** As a user, I want to sign in with GitHub so that only authorized users can reach file operations.

| ID | Acceptance criterion | Source | Status | Evidence |
| --- | --- | --- | --- | --- |
| 1.1 | WHEN a browser user signs in, THE SYSTEM SHALL use GitHub OAuth and create a session only after a successful callback and identity lookup. | L11, L29 (p1) | Done | T6, T7. A live GitHub sign-in is not verified. |
| 1.2 | IF a request is not authenticated, THEN THE SYSTEM SHALL deny file operations. | L11, L29 (p1) | Done | T1, T2, T13 |
| 1.3 | THE SYSTEM SHALL read `GITHUB_CLIENT_ID` and `GITHUB_CLIENT_SECRET` from configuration. | L87 (p2), L97-L98 (p3) | Done | S6 |
| 1.4 | WHEN a request carries a GitHub bearer token, THE SYSTEM SHALL validate it with GitHub and resolve a stable user ID. | L127-L154 (p3-4) | Done | T4, T5 |
| 1.5 | THE SYSTEM SHALL limit each file operation to the authenticated user's own files. | L29 (p1), L185 (p4) | Done | T8 |
| 1.6 | WHILE in production mode, THE SYSTEM SHALL disable local development login and the development token. | Impl | Done | S1, S3 |

### Requirement 2: CSRF protection

**User story:** As a user, I want state-changing requests protected from cross-site request forgery.

| ID | Acceptance criterion | Source | Status | Evidence |
| --- | --- | --- | --- | --- |
| 2.1 | IF a state-changing request has no valid CSRF token, THEN THE SYSTEM SHALL reject it without changing files. | L12, L31 (p1) | Done | T1, T8 |
| 2.2 | THE SYSTEM SHALL give command-line clients a way to get a CSRF token for their session. | L120 (p3) | Done | `GET /csrf_token`; T11 |
| 2.3 | WHEN a command-line client sends a valid bearer token, session cookie, and CSRF token over HTTPS, THE SYSTEM SHALL accept the request. | L7 (p1), L86 (p2), L118-L122 (p3) | Done | T12. `curl` needs `--referer`. |
| 2.4 | THE DEPLOYMENT SHALL expose the application on a registered domain name. | L86 (p2) | Gap | Operator prerequisite. No domain is named or configured. |

### Requirement 3: Upload validation

**User story:** As a user, I want unsafe filenames and file types rejected.

| ID | Acceptance criterion | Source | Status | Evidence |
| --- | --- | --- | --- | --- |
| 3.1 | WHEN receiving a filename, THE SYSTEM SHALL sanitize it with Werkzeug's `secure_filename`. | L13, L33 (p1) | Done | T16 |
| 3.2 | IF a file extension is not allowed, THEN THE SYSTEM SHALL reject the file. The list is set by `ALLOWED_EXTENSIONS`. | L14, L35 (p1); the variable is Impl | Done | T16 |
| 3.3 | IF a request exceeds 16 MB, THEN THE SYSTEM SHALL reject it. | Impl | Done | T16 |
| 3.4 | WHEN a file is uploaded, THE SYSTEM SHALL warn the user and log that it was not scanned, without requiring a scanner. | D3 | Done | T9, T10 |
| 3.5 | IF the sanitized filename already exists for the user, THEN THE SYSTEM SHALL reject the upload. | D2 | Done | T8 |

### Requirement 4: Encryption

**User story:** As a user, I want stored files encrypted so that storage access alone does not reveal them.

| ID | Acceptance criterion | Source | Status | Evidence |
| --- | --- | --- | --- | --- |
| 4.1 | WHEN a file is uploaded, THE SYSTEM SHALL encrypt it with AES before storing it. | L19, L37 (p1) | Done | AES-256-GCM; T8, T20 |
| 4.2 | THE SYSTEM SHALL derive the encryption key from the user's file password. | L19 (p1) | Done | PBKDF2-HMAC-SHA256; T8. This is our reading of "password as padding". |
| 4.3 | WHEN the correct password is supplied, THE SYSTEM SHALL decrypt the file. | L20 (p1) | Done | T8 |
| 4.4 | IF the password is wrong, THEN THE SYSTEM SHALL produce no decrypted file. | Derived from L19-L20 | Done | T8 |
| 4.5 | IF the stored ciphertext was altered, THEN THE SYSTEM SHALL produce no decrypted file. | Derived from L37 | Done | T17 |
| 4.6 | THE SYSTEM SHALL decrypt a file before sending it to the user. | L37 (p1) | Done | T8 |

### Requirement 5: Security headers

**User story:** As a user, I want browser responses hardened.

| ID | Acceptance criterion | Source | Status | Evidence |
| --- | --- | --- | --- | --- |
| 5.1 | THE SYSTEM SHALL send a Content-Security-Policy header. | L39 (p1) | Done | T18. The policy still allows inline scripts and styles. |
| 5.2 | THE SYSTEM SHALL send a Strict-Transport-Security header. | L39 (p1) | Done | T18. Browsers apply it only over HTTPS. |
| 5.3 | THE SYSTEM SHALL send an X-Content-Type-Options header. | L39 (p1) | Done | T18 |

### Requirement 6: Session management

**User story:** As a user, I want my session kept securely and ended when I log out.

| ID | Acceptance criterion | Source | Status | Evidence |
| --- | --- | --- | --- | --- |
| 6.1 | THE SYSTEM SHALL keep authenticated state between requests from the same user. | L43 (p2) | Done | T1, T6 |
| 6.2 | THE SYSTEM SHALL mark session cookies HttpOnly, and Secure in production mode unless `FLASK_APP_URL` is a plain HTTP loopback address. | L43 (p2); the exception is Derived from L99, L181 | Done | T18, S1, S5 |
| 6.3 | WHEN a user logs in, THE SYSTEM SHALL regenerate the session. | L43 (p2) | Done | T19 |
| 6.4 | WHEN a user logs out, THE SYSTEM SHALL destroy the session so that a copied cookie no longer works. | L43 (p2) | Done | T1, T3 |
| 6.5 | WHEN the application restarts, THE SYSTEM SHALL require users to sign in again. It runs as a single process. | D1 | Done | T2 |

### Requirement 7: File operations

**User story:** As a user, I want to upload, retrieve, download, list, and delete files.

| ID | Acceptance criterion | Source | Status | Evidence |
| --- | --- | --- | --- | --- |
| 7.1 | THE SYSTEM SHALL let a user upload a file. | L7, L19 (p1) | Done | T8, T10, T11 |
| 7.2 | THE SYSTEM SHALL let a user retrieve (decrypt) a specific file. | L20 (p1) | Done | T8, T10, T11 |
| 7.3 | THE SYSTEM SHALL let a user download a retrieved file. | L21 (p1) | Done | T8, T11 |
| 7.4 | THE SYSTEM SHALL list the user's encrypted and decrypted files. | L22 (p1) | Done | T20. "All files" is read as the user's own files. |
| 7.5 | THE SYSTEM SHALL let a user delete a specific file, including its decrypted copy. | L23 (p1) | Done | T8, T11 |

### Requirement 8: Storage layout and naming

**User story:** As a user, I want my files kept separately and addressed by their original names.

| ID | Acceptance criterion | Source | Status | Evidence |
| --- | --- | --- | --- | --- |
| 8.1 | THE SYSTEM SHALL create a separate directory for each authenticated user. | L185 (p4) | Done | T8, T20 |
| 8.2 | THE SYSTEM SHALL store uploads in `app/upload_files/$GITHUB_USER_ID`. | L76 (p2), L186 (p4) | Done | T20 |
| 8.3 | THE SYSTEM SHALL store decrypted files in `app/decrypted_file/$GITHUB_USER_ID`. | L77 (p2), L187 (p4), D4 | Done | T20 |
| 8.4 | THE SYSTEM SHALL prefix stored encrypted files with `encrypted_`. | L188 (p4) | Done | T20 |
| 8.5 | THE SYSTEM SHALL accept the original name, without `encrypted_`, when retrieving. | L189 (p4) | Done | T8. Names are sanitized first. |
| 8.6 | WHEN a user logs out, THE SYSTEM SHALL delete that user's decrypted files and report any failure. | L198 (p4), see note | Done | T3, T20 |

Note on 8.6: the only explicit PDF text is inside a To-Do item. It is kept despite D5 because the application already did it. The caching part of that item is excluded.

### Requirement 9: Application structure

**User story:** As a maintainer, I want the code laid out as the PDF describes.

| ID | Acceptance criterion | Source | Status | Evidence |
| --- | --- | --- | --- | --- |
| 9.1 | THE SYSTEM SHALL be built with Python and Flask. | L5 (p1) | Done | All tests |
| 9.2 | THE PROJECT SHALL contain `__init__.py`, `routes.py`, `encryption.py`, `utils.py`, `oauth.py`, and `auth.py` with the described roles. | L51-L55, L57 (p2) | Untested | All exist. No file operation calls the bcrypt helpers in `auth.py`. |
| 9.3 | `logging_filter.py` SHALL hold the logging filter and formatter. | L56 (p2) | Done | S8 |
| 9.4 | THE PROJECT SHALL contain the eight named templates. | L58-L66 (p2) | Done | T10. Operation templates are dashboard fragments. |
| 9.5 | THE PROJECT SHALL contain the five named JavaScript files for their operations. | L68-L73 (p2) | Accepted | Placeholders with no behavior (D10). |
| 9.6 | THE PROJECT SHALL contain `styles.css`. | L74-L75 (p2) | Done | T10. Placed at `static/css/`; the PDF tree drawing is ambiguous. |
| 9.7 | THE PROJECT SHALL contain `upload_files`, `decrypted_file`, `logs`, `.env`, and `run.py` as shown. | L76-L80 (p2) | Done | T20. `.env` is made by the user. |
| 9.8 | THE PROJECT SHALL keep `.env` out of the repository. | L79 (p2) | Checked | `git check-ignore .env` |
| 9.9 | THE PROJECT root folder SHALL be `ak_ssfs_python`. | L49 (p2) | Accepted | The repository is `gic`. |

### Requirement 10: Runtime and configuration

**User story:** As an operator, I want to configure the application with a `.env` file.

| ID | Acceptance criterion | Source | Status | Evidence |
| --- | --- | --- | --- | --- |
| 10.1 | THE SYSTEM SHALL run on Python 3.9.5 or later. | L85 (p2), D6 | Partial | 28 tests pass locally on 3.9.5 and 3.15.3. Other versions are untested. CI has not run on GitHub. |
| 10.2 | THE SYSTEM SHALL load `SECRET_KEY` and the GitHub credentials from `.env`. | L89-L98 (p2-3) | Checked | Startup with a `.env` file only. |
| 10.3 | THE SYSTEM SHALL use `FLASK_APP_URL`. | L99 (p3) | Done | T14 |
| 10.4 | THE SYSTEM SHALL use the certificate at `SSL_CERT_PATH`. | L100 (p3), D7 | Done | S6 |
| 10.5 | WHEN `REQUESTS_CA_BUNDLE` is set, THE SYSTEM SHALL verify outbound HTTPS calls against it. | L101 (p3) | Done | S6 covers the shared mechanism. It takes precedence over `SSL_CERT_PATH`. |
| 10.6 | THE PROJECT SHALL have the certificate files in place, or explain how to supply them. | L104 (p3), D7 | Done | README "Certificates"; S7 |
| 10.7 | WHEN started with the PDF's `.env` variables, THE SYSTEM SHALL be usable at `http://127.0.0.1:5000`. | L93-L102 (p3), L181 (p4) | Checked | Redirects to GitHub; S5. `SECRET_KEY` needs at least 32 characters. |

### Requirement 11: Containerized deployment

**User story:** As an operator, I want to run the application as a container.

| ID | Acceptance criterion | Source | Status | Evidence |
| --- | --- | --- | --- | --- |
| 11.1 | THE PROJECT SHALL provide a Dockerfile that builds the application image. | L106 (p3) | Checked | Built with Docker 29.10 in WSL. |
| 11.2 | THE PROJECT SHALL provide `docker-compose.yaml` to run the application locally. | L106 (p3) | Checked | `docker compose up` |
| 11.3 | THE IMAGE SHALL be deployable on any containerized platform, as one instance. | L106 (p3), D1 | Partial | Verified with Docker Compose only. |
| 11.4 | WHEN started with Compose, THE SYSTEM SHALL be reachable from the host at `http://127.0.0.1:5000`. | Derived from L106, L181 | Checked | `curl` from Windows |
| 11.5 | THE IMAGE SHALL NOT contain `.env`, secrets, or user files; they are supplied at run time. | Derived from L79, L104 | Checked | Image contents inspected. |
| 11.6 | WHEN the container is recreated, THE SYSTEM SHALL keep encrypted uploads and logs. | Derived from L76, L78 | Checked | Both present after recreation. |

### Requirement 12: Browser access

**User story:** As a user, I want to use the application from a web browser.

| ID | Acceptance criterion | Source | Status | Evidence |
| --- | --- | --- | --- | --- |
| 12.1 | THE SYSTEM SHALL offer every file operation in the browser. | L7 (p1), L108-L112 (p3) | Done | T10 |
| 12.2 | WHEN an unauthenticated user opens the application URL, THE SYSTEM SHALL redirect to the GitHub login page. | L114 (p3), D8 | Done | T13, T14 |
| 12.3 | THE PROJECT SHALL provide step-by-step access instructions and the referenced screenshots. | L3 (p1), L116 (p3), L189-L192 (p4) | Partial | `misc/screenshots/README.md` with new screenshots. The PDF's original image files are not available. |

### Requirement 13: Command-line access

**User story:** As a user, I want to run file operations from the command line.

| ID | Acceptance criterion | Source | Status | Evidence |
| --- | --- | --- | --- | --- |
| 13.1 | THE SYSTEM SHALL support `curl` with a bearer token and a CSRF token. | L118-L120 (p3) | Checked | All operations with a cookie jar; delete over HTTPS with `--referer`. |
| 13.2 | THE PROJECT SHALL provide a Python command-line utility. | L122 (p3) | Done | T11, T12. Named `command_line_operator.py`; the PDF writes `command-line_operator.py`. |
| 13.3 | The upload example SHALL work as documented. | L127 (p3), D9 | Accepted | Its `csrf_token` header works (T15). A `password` field must be added. |
| 13.4 | The retrieve example SHALL work as documented. | L133 (p3), D9 | Accepted | The application needs POST with a password, not GET. |
| 13.5 | The download example SHALL work as documented. | L139 (p3) | Done | T8. The file must be retrieved first. |
| 13.6 | The list example SHALL work as documented. | L145 (p3) | Done | T4 |
| 13.7 | The delete example SHALL work as documented. | L151 (p4), D9 | Done | T15 |

### Requirement 14: Installation and startup

**User story:** As an operator, I want to install and start the application with the documented steps.

| ID | Acceptance criterion | Source | Status | Evidence |
| --- | --- | --- | --- | --- |
| 14.1 | THE PROJECT SHALL be cloneable from the documented repository. | L158-L168 (p4) | Accepted | This repository is `andytanoko/gic`. |
| 14.2 | THE PROJECT SHALL install with `pip install -r requirements.txt`. | L170-L174 (p4) | Checked | Installed on both tested Python versions. |
| 14.3 | WHEN `python run.py` is run, THE SYSTEM SHALL serve at `http://127.0.0.1:5000`. | L176-L181 (p4) | Checked | Startup check |

## Open questions

| ID | Question | Criteria |
| --- | --- | --- |
| Q5 | What domain name will be used? | 2.4 |

Q1-Q4 are answered by D7-D9.

## Traceability matrix

| PDF lines | Page | PDF content | Criteria or treatment |
| --- | --- | --- | --- |
| L1-L8 | 1 | Title and introduction | 7.1, 9.1, 12.1, 12.3 |
| L9-L10 | 1 | Security heading | Heading only |
| L11 | 1 | GitHub OAuth | 1.1, 1.2 |
| L12 | 1 | CSRF | 2.1 |
| L13 | 1 | Secure filename | 3.1 |
| L14 | 1 | Extension check | 3.2 |
| L15 | 1 | Marked To-Do | Excluded (D5); warning in 3.4 |
| L16-L18 | 1 | Feature heading | Heading only |
| L19 | 1 | Upload | 4.1, 4.2, 4.4, 7.1 |
| L20 | 1 | Retrieve | 4.3, 4.4, 7.2 |
| L21 | 1 | Download | 7.3 |
| L22 | 1 | List | 7.4 |
| L23 | 1 | Delete | 7.5 |
| L24-L28 | 1 | Security introduction | Informational |
| L29-L30 | 1 | Authentication | 1.1, 1.2, 1.5 |
| L31-L32 | 1 | CSRF | 2.1 |
| L33-L34 | 1 | Secure filenames | 3.1 |
| L35-L36 | 1 | File type validation | 3.2 |
| L37-L38 | 1 | Encryption | 4.1, 4.5, 4.6 |
| L39-L40 | 1 | Security headers | 5.1, 5.2, 5.3 |
| L41-L42 | 2 | Marked To-Do | Excluded (D5); warning in 3.4 |
| L43-L44 | 2 | Session management | 6.1-6.4 |
| L45-L83 | 2 | Folder structure | 8.2, 8.3, 9.2-9.9 |
| L84-L85 | 2 | Python version | 10.1 |
| L86 | 2 | Domain name | 2.3, 2.4 |
| L87-L88 | 2 | OAuth setup | 1.3 |
| L89-L98 | 2-3 | `.env` basics | 10.2, 10.7 |
| L99 | 3 | `FLASK_APP_URL` | 10.3 |
| L100 | 3 | `SSL_CERT_PATH` | 10.4 |
| L101 | 3 | `REQUESTS_CA_BUNDLE` | 10.5 |
| L102-L105 | 3 | Certificate files | 10.6 |
| L106-L107 | 3 | Dockerized | 11.1-11.6 |
| L108-L117 | 3 | Browser use | 12.1-12.3 |
| L118-L126 | 3 | Command line | 2.2, 2.3, 13.1, 13.2 |
| L127-L129 | 3 | Upload example | 1.4, 13.3 |
| L130-L135 | 3 | Retrieve example | 13.4 |
| L136-L141 | 3 | Download example | 13.5 |
| L142-L147 | 3-4 | List example | 13.6 |
| L148-L153 | 4 | Delete example | 13.7 |
| L154-L155 | 4 | Placeholder explanation | 1.4 |
| L156-L182 | 4 | Installation | 14.1-14.3 |
| L183-L193 | 4 | Storage details | 1.5, 8.1-8.5, 12.3 |
| L194-L202 | 4-5 | To-Do section | Excluded (D5), except logout cleanup in 8.6 |
| L203-L207 | 5 | Contributing contact | Informational |

Criteria that come from a decision or existing behavior rather than a PDF line: 1.6 and 3.3 (Impl), 3.5 (D2), and 6.5 (D1).

## Test key

| Key | Test |
| --- | --- |
| T1 | `test_logout_revokes_cookie_and_requires_csrf` |
| T2 | `test_restart_invalidates_existing_cookie` |
| T3 | `test_logout_reports_cleanup_failure_and_still_revokes_session` |
| T4 | `test_bearer_auth_uses_github_user_api` |
| T5 | `test_github_outage_is_not_reported_as_invalid_credentials` |
| T6 | `test_oauth_callback_establishes_a_revocable_session` |
| T7 | `test_invalid_oauth_profile_does_not_log_in` |
| T8 | `test_file_flow_collision_and_user_isolation` |
| T9 | `test_upload_succeeds_without_scanner_and_reports_todo` |
| T10 | `test_browser_warns_uploaded_files_are_not_scanned` |
| T11 | `test_cli_file_operations` |
| T12 | `test_cli_file_operations_over_https` |
| T13 | `test_anonymous_requests_are_denied` |
| T14 | `test_github_login_uses_configured_app_url` |
| T15 | `test_pdf_csrf_token_header_is_accepted` |
| T16 | `test_unsafe_uploads_are_rejected_or_sanitized` |
| T17 | `test_altered_ciphertext_produces_no_plaintext` |
| T18 | `test_security_headers_and_httponly_cookie` |
| T19 | `test_new_login_revokes_the_previous_session` |
| T20 | `test_default_storage_layout_and_logout_cleanup` |
| S1 | `test_production_requires_secret_and_disables_local_auth` |
| S2 | `test_development_login_uses_fixed_storage_identity` |
| S3 | `test_development_bearer_token_is_rejected_in_production` |
| S4 | `test_development_bearer_token_uses_fixed_identity` |
| S5 | `test_loopback_http_without_app_env_stays_in_production_mode` |
| S6 | `test_configured_ca_bundle_is_used_for_github_calls` |
| S7 | `test_missing_certificate_file_stops_startup` |
| S8 | `test_logs_redact_tokens_and_passwords` |

T1-T20 are in `tests/test_core_workflows.py`; S1-S8 are in `tests/test_security_controls.py`.
