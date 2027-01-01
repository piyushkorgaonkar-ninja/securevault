# SecureVault – File Encryption & Decryption Tool

SecureVault is a cybersecurity application designed to protect sensitive files from unauthorized access by encrypting them before storage and allowing authorized users to decrypt them when required.

The project demonstrates practical implementation of cryptographic techniques, secure authentication, password hashing, and security auditing.

## Features

- **User Authentication:** Registration and login with securely hashed passwords using Werkzeug.
- **AES-256-GCM Encryption:** Encrypts files while providing confidentiality and integrity protection.
- **Secure Key Derivation:** Uses PBKDF2-HMAC-SHA256 with 200,000 iterations.
- **Unique Cryptographic Parameters:** Generates a random salt and nonce for each encrypted file.
- **Dashboard:** Displays file metadata and encryption-related information.
- **Audit Logging:** SQLite database records encryption, decryption, failed operations, and deletion events.
- **Security Tips:** Provides guidance on maintaining strong passphrases.

## Technologies Used

- Python
- Flask
- SQLite
- Werkzeug
- AES-256-GCM
- PBKDF2-HMAC-SHA256
- HTML, CSS and JavaScript

## Installation and Setup

### 1. Clone the Repository

```bash
git clone YOUR_REPOSITORY_URL
cd SecureVault
```

### 2. Create a Virtual Environment

```bash
python -m venv venv
```

### 3. Activate the Virtual Environment

**Windows:**
```bash
venv\Scripts\activate
```

**macOS/Linux:**
```bash
source venv/bin/activate
```

### 4. Install Dependencies

```bash
pip install -r requirements.txt
```

### 5. Run the Application

```bash
python app.py
```

Open the local URL displayed in your terminal to access SecureVault.

## Security Implementation

- Passwords are stored using secure password hashing.
- AES-256-GCM provides authenticated encryption.
- PBKDF2 derives encryption keys from user passphrases.
- Random salts and nonces are generated for individual files.
- Audit logs help track important application activities.

## Future Scope

- Multi-factor authentication.
- Secure cloud storage integration.
- File integrity verification.
- Improved key management.
- Support for additional file formats and larger files.

## Project Objective

To demonstrate how cryptographic algorithms and secure authentication mechanisms can be combined to protect sensitive digital information from unauthorized access.

---

## Application Screenshots

### Login Page
![Login Page](templates/login.png)

### Dashboard
![Dashboard](templates/dashboard.png)

### File Encryption
![File Encryption](templates/encryption.png)

**Project Type:** Cybersecurity / Data Protection

**Status:** Academic Capstone Project
