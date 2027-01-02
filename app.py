import base64
import hashlib
import io
import os
import secrets
import sqlite3
from datetime import datetime, timezone
from functools import wraps
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from flask import (
    Flask,
    flash,
    redirect,
    render_template,
    request,
    send_file,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", secrets.token_hex(32))
app.config["MAX_CONTENT_LENGTH"] = 25 * 1024 * 1024  # 25 MB upload limit

BASE_DIR = Path(__file__).resolve().parent
VAULT_DIR = BASE_DIR / "vault_storage"
DB_PATH = BASE_DIR / "vault.db"
VAULT_DIR.mkdir(exist_ok=True)


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with get_db() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS files (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                original_name TEXT NOT NULL,
                stored_name TEXT UNIQUE NOT NULL,
                size_bytes INTEGER NOT NULL,
                salt_b64 TEXT NOT NULL,
                nonce_b64 TEXT NOT NULL,
                uploaded_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users (id)
            );

            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER,
                action TEXT NOT NULL,
                detail TEXT NOT NULL,
                status TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            """
        )


def log_event(user_id, action: str, detail: str, status: str = "SUCCESS"):
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    with get_db() as conn:
        conn.execute(
            "INSERT INTO audit_logs (user_id, action, detail, status, created_at) VALUES (?, ?, ?, ?, ?)",
            (user_id, action, detail, status, now),
        )


def derive_key(passphrase: str, salt: bytes) -> bytes:
    """Derive a 256-bit AES key using PBKDF2-HMAC-SHA256."""
    return hashlib.pbkdf2_hmac("sha256", passphrase.encode("utf-8"), salt, 200_000, dklen=32)


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "user_id" not in session:
            flash("Please log in to access SecureVault.", "warning")
            return redirect(url_for("login"))
        return view(*args, **kwargs)

    return wrapped


@app.route("/")
def index():
    if "user_id" in session:
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        if len(username) < 3 or len(password) < 8:
            flash("Username must be at least 3 characters and password at least 8 characters.", "danger")
            return render_template("auth.html", mode="register")

        now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        try:
            with get_db() as conn:
                cur = conn.execute(
                    "INSERT INTO users (username, password_hash, created_at) VALUES (?, ?, ?)",
                    (username, generate_password_hash(password), now),
                )
                user_id = cur.lastrowid
            log_event(user_id, "REGISTER", f"User '{username}' registered.")
            flash("Account created! Please log in.", "success")
            return redirect(url_for("login"))
        except sqlite3.IntegrityError:
            flash("That username is already taken.", "danger")

    return render_template("auth.html", mode="register")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        with get_db() as conn:
            user = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()

        if user and check_password_hash(user["password_hash"], password):
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            log_event(user["id"], "LOGIN", f"User '{username}' signed in.")
            return redirect(url_for("dashboard"))

        log_event(None, "LOGIN", f"Failed login attempt for '{username}'.", status="FAILED")
        flash("Invalid username or password.", "danger")

    return render_template("auth.html", mode="login")


@app.route("/logout")
def logout():
    user_id = session.get("user_id")
    username = session.get("username", "unknown")
    if user_id:
        log_event(user_id, "LOGOUT", f"User '{username}' signed out.")
    session.clear()
    flash("You have been logged out.", "info")
    return redirect(url_for("login"))


@app.route("/dashboard")
@login_required
def dashboard():
    user_id = session["user_id"]
    with get_db() as conn:
        files = conn.execute(
            "SELECT * FROM files WHERE user_id = ? ORDER BY id DESC", (user_id,)
        ).fetchall()
        logs = conn.execute(
            "SELECT * FROM audit_logs WHERE user_id = ? ORDER BY id DESC LIMIT 12",
            (user_id,),
        ).fetchall()

    total_bytes = sum(f["size_bytes"] for f in files)
    return render_template(
        "dashboard.html",
        files=files,
        logs=logs,
        total_bytes=total_bytes,
    )


@app.route("/encrypt", methods=["POST"])
@login_required
def encrypt_file():
    uploaded = request.files.get("file")
    passphrase = request.form.get("passphrase", "")

    if not uploaded or uploaded.filename == "":
        flash("Please select a file to encrypt.", "danger")
        return redirect(url_for("dashboard"))
    if len(passphrase) < 6:
        flash("Encryption passphrase must be at least 6 characters.", "danger")
        return redirect(url_for("dashboard"))

    original_name = secure_filename(uploaded.filename) or "unnamed_file"
    plaintext = uploaded.read()
    size_bytes = len(plaintext)

    salt = os.urandom(16)
    nonce = os.urandom(12)
    key = derive_key(passphrase, salt)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, original_name.encode("utf-8"))

    stored_name = f"{secrets.token_hex(12)}.enc"
    (VAULT_DIR / stored_name).write_bytes(ciphertext)

    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    with get_db() as conn:
        conn.execute(
            """
            INSERT INTO files (user_id, original_name, stored_name, size_bytes, salt_b64, nonce_b64, uploaded_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                session["user_id"],
                original_name,
                stored_name,
                size_bytes,
                base64.b64encode(salt).decode("ascii"),
                base64.b64encode(nonce).decode("ascii"),
                now,
            ),
        )

    log_event(session["user_id"], "ENCRYPT", f"Encrypted '{original_name}' -> {stored_name}")
    flash(f"'{original_name}' encrypted and stored securely with AES-256-GCM.", "success")
    return redirect(url_for("dashboard"))


@app.route("/decrypt/<int:file_id>", methods=["POST"])
@login_required
def decrypt_file(file_id: int):
    passphrase = request.form.get("passphrase", "")
    user_id = session["user_id"]

    with get_db() as conn:
        row = conn.execute(
            "SELECT * FROM files WHERE id = ? AND user_id = ?", (file_id, user_id)
        ).fetchone()

    if not row:
        flash("File not found.", "danger")
        return redirect(url_for("dashboard"))

    enc_path = VAULT_DIR / row["stored_name"]
    if not enc_path.exists():
        log_event(user_id, "DECRYPT", f"Missing blob for '{row['original_name']}'.", status="FAILED")
        flash("Encrypted file blob is missing on disk.", "danger")
        return redirect(url_for("dashboard"))

    key = derive_key(passphrase, base64.b64decode(row["salt_b64"]))
    nonce = base64.b64decode(row["nonce_b64"])
    ciphertext = enc_path.read_bytes()

    try:
        plaintext = AESGCM(key).decrypt(nonce, ciphertext, row["original_name"].encode("utf-8"))
    except InvalidTag:
        log_event(
            user_id,
            "DECRYPT",
            f"Failed integrity/passphrase check for '{row['original_name']}'.",
            status="FAILED",
        )
        flash("Decryption failed: wrong passphrase or file was tampered with.", "danger")
        return redirect(url_for("dashboard"))

    log_event(user_id, "DECRYPT", f"Decrypted and downloaded '{row['original_name']}'.")
    return send_file(
        io.BytesIO(plaintext),
        as_attachment=True,
        download_name=row["original_name"],
    )


@app.route("/delete/<int:file_id>", methods=["POST"])
@login_required
def delete_file(file_id: int):
    user_id = session["user_id"]
    with get_db() as conn:
        row = conn.execute(
            "SELECT * FROM files WHERE id = ? AND user_id = ?", (file_id, user_id)
        ).fetchone()
        if row:
            conn.execute("DELETE FROM files WHERE id = ? AND user_id = ?", (file_id, user_id))

    if row:
        enc_path = VAULT_DIR / row["stored_name"]
        if enc_path.exists():
            enc_path.unlink()
        log_event(user_id, "DELETE", f"Deleted '{row['original_name']}' ({row['stored_name']}).")
        flash(f"Deleted '{row['original_name']}'.", "info")
    else:
        flash("File not found.", "danger")
    return redirect(url_for("dashboard"))


if __name__ == "__main__":
    init_db()
    app.run(host="127.0.0.1", port=5000, debug=True)
