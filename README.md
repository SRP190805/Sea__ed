# Sealed Envelope
File encryption tool (Flask, AES-256-GCM, PBKDF2-HMAC-SHA256, SQLite).

## Problem
Unencrypted files are exposed if a device is lost or a file is shared insecurely.

## The twist
Each `.enc` file has a public label (recipient, note). It is readable without the password
but authenticated, so any edit makes decryption fail.

## Run
    python -m venv venv
    source venv/bin/activate      # Windows: venv\Scripts\activate
    pip install -r requirements.txt
    python app.py                 # http://127.0.0.1:5000
    python -m pytest

## Features
Wax seal code: compare a short fingerprint with the sender to detect a swapped file.
Encrypt, decrypt, read label, forged-copy demo, history, dashboard counts.

## Structure
`encryption/` engine, `database/` model, `app.py` routes, `templates/`, `static/`, `tests/`.

## Security notes
- Passwords and keys are never stored; files are processed in memory.
- The label is public and unverified until decryption succeeds. It shows the file was not
  changed, not who created it.
- Filenames are encrypted in the file, but the local history stores them.
- Local single-user tool: no login, not hardened for internet hosting.

## Future work
Login and multi-user, settings, chunked encryption for large files, screenshots.

## Screenshots
![Dashboard](docs/screenshots/app-dashboard.png)
![Encrypt](docs/screenshots/app-encrypt.png)
![Result](docs/screenshots/app-result.png)

Full report: [docs/Project_Report.pdf](docs/Project_Report.pdf)
