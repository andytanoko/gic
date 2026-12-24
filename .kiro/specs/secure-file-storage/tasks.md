# Implementation Plan: Secure File Storage

Each task lists the criteria in [requirements.md](requirements.md) that it serves. PDF To-Do items are excluded.

- [x] 1. GitHub OAuth, bearer-token authentication, and per-user access
  - _Requirements: 1.1, 1.3, 1.4, 1.5, 1.6_
- [x] 2. CSRF protection and token endpoint
  - _Requirements: 2.1, 2.2_
- [x] 3. Upload validation, unscanned-file warning, and duplicate rejection
  - _Requirements: 3.1, 3.2, 3.3, 3.4, 3.5_
- [x] 4. AES encryption with password-derived keys
  - _Requirements: 4.1, 4.2, 4.3, 4.4, 4.5, 4.6_
- [x] 5. Security headers and revocable in-memory sessions
  - _Requirements: 5.1, 5.2, 5.3, 6.1, 6.3, 6.4, 6.5_
- [x] 6. File operations and per-user storage
  - _Requirements: 7.1, 7.2, 7.3, 7.5, 8.1, 8.2, 8.3, 8.4, 8.5_
- [x] 7. PDF folder layout, command-line access, and CI on 3.9.5 and 3.15.3
  - _Requirements: 9.1, 9.4, 9.6, 9.7, 9.8, 13.2, 13.5, 13.6, 14.2_
- [x] 8. Command-line requests over HTTPS
  - [x] 8.1 Send `Referer` from the CLI and add an HTTPS test with CSRF enabled.
  - [x] 8.2 Document `--referer` for `curl` and verify with a cookie jar.
  - _Requirements: 2.3, 13.1_
- [x] 9. Container deployment
  - [x] 9.1 Add `Dockerfile` and `.dockerignore`.
  - [x] 9.2 Add `docker-compose.yaml` with one worker, loopback publishing, and volumes.
  - [x] 9.3 Build and run it; check reachability, image contents, and data kept after recreation.
  - _Requirements: 11.1, 11.2, 11.3, 11.4, 11.5, 11.6_
- [x] 10. Certificate and URL configuration
  - [x] 10.1 Implement `SSL_CERT_PATH` and test it, including a missing file.
  - [x] 10.2 Update `.env.example` and explain how to supply `cacert.pem`.
  - [x] 10.3 Use `FLASK_APP_URL` for the OAuth callback.
  - _Requirements: 10.3, 10.4, 10.5, 10.6_
- [x] 11. Make the PDF's `.env` and startup steps work
  - [x] 11.1 Allow non-Secure cookies only for a loopback `http://` `FLASK_APP_URL`.
  - [x] 11.2 Check `.env` loading and `python run.py` startup.
  - _Requirements: 6.2, 10.2, 10.7, 14.3_
- [x] 12. PDF behavior differences
  - [x] 12.1 Redirect to GitHub from the application URL.
  - [x] 12.2 Accept the `csrf_token` header on the real server.
  - [x] 12.3 Document upload and retrieve with a password, and retrieve with POST.
  - _Requirements: 12.2, 13.3, 13.4, 13.7_
- [x] 13. Structure and documentation
  - [x] 13.1 Keep the JavaScript files as intentional placeholders.
  - [x] 13.2 Move the log formatter into `logging_filter.py`; keep the bcrypt helpers because the PDF asks for them.
  - [x] 13.3 Add step-by-step instructions and screenshots under `misc/screenshots/`.
  - [x] 13.4 Record the accepted differences.
  - _Requirements: 9.2, 9.3, 9.5, 9.9, 12.3, 14.1_
- [x] 14. Add missing tests
  - _Requirements: 1.2, 1.3, 3.1, 3.2, 3.3, 4.5, 5.1, 5.2, 5.3, 6.2, 6.3, 7.4, 8.2, 8.3, 8.4, 8.6, 9.3, 12.1_

## Open

- [ ] 15. Verify outside this machine
  - [ ] 15.1 Sign in with a real GitHub OAuth app.
  - [ ] 15.2 Run the CI workflow on GitHub.
  - [ ] 15.3 Choose a domain name and HTTPS setup (Q5).
  - _Requirements: 1.1, 2.4, 10.1_
