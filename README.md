# SecureVault — File Encryption & Decryption Tool

Cybersecurity Capstone Project addressing **Data Protection** (preventing unauthorized access to sensitive files stored in plaintext).

## Features
- User registration & login with hashed passwords (`Werkzeug` PBKDF2/scrypt hashing)
- Authenticated file encryption/decryption using **AES-256-GCM**
- Key derivation with **PBKDF2-HMAC-SHA256** (200,000 iterations + per-file random salt & nonce)
- Metadata dashboard and SQLite audit log of encrypt, decrypt, failed, and delete events
- Built-in security tips for passphrase hygiene

## Setup & Run
```bash
python -m venv venv
# Windows: venv\Scripts\activate
# macOS/Linux: source venv/bin/activate
pip install -r requirements.txt
python app.py
