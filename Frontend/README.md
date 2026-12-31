# SafeGuard web — Frontend Preview

A multi-page, responsive light-theme frontend prototype for the SafeGuard web scam-message and cyberbullying protection project.

## Pages
- `index.html` — Sign in
- `register.html` — Create account
- `dashboard.html` — User dashboard
- `scanner.html` — Message scanner with demonstration-only keyword signals
- `uploads.html` — Screenshot/document/bulk file selection UI
- `url-qr.html` — URL and QR scanner UI
- `history.html` — Sample scan history
- `profile.html` — Profile
- `settings.html` — Settings

## Run locally
1. Extract the ZIP.
2. Open the `SafeGuard_AI_Frontend` folder in VS Code.
3. Open `index.html` with the Live Server extension.

## Important limitations
This is a **frontend-only prototype**. Login and registration do not authenticate users. No password is saved or verified. Scan results and dashboard metrics are sample/demo content. File selection does not upload or parse files. QR images are not decoded and URLs are not checked against reputation services.

The next phase must add Flask routes, secure password hashing, server-side session authentication, per-user authorization, database-backed scan history, upload validation, OCR/QR decoding, and the two trained SVM models. Do not deploy this prototype as a secure authenticated application.
