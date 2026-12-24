# To-Do

Future work identified in the source document, `SFSD README.pdf` (kept outside this repository):

- [ ] Secure file sharing and key storage.
- [ ] Use a datastore for uploaded files.
- [ ] Add caching.
- [ ] Record downloads and file sharing.
- [ ] Add malware scanning for uploads. Files are currently **not scanned**.
- [ ] Deploy to Bento using CICD3.0.
- [ ] Configure an approved domain, CORS, and CSRF for deployment.

The PDF also calls for deleting decrypted files on logout. The application
already attempts this cleanup and reports failures.
