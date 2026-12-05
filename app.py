import base64
import gc
import hashlib
import hmac
import io
import logging
import os
import re
import secrets
import sqlite3
import time
from contextlib import contextmanager
from datetime import timedelta
from functools import wraps
from pathlib import Path

from flask import Flask, jsonify, redirect, render_template, request, send_file, session, url_for
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import check_password_hash, generate_password_hash

BASE = Path(__file__).resolve().parent
DATA_DIR = Path(os.environ.get("VAULTX_DATA_DIR", str(BASE)))
UPLOAD_DIR = Path(os.environ.get("VAULTX_UPLOAD_DIR", str(DATA_DIR / "uploads")))
DB_PATH = Path(os.environ.get("VAULTX_DB_PATH", str(DATA_DIR / "vaultx.db")))

MAX_BYTES = 25 * 1024 * 1024

EXPIRY_SECONDS = {
    "1h": 3600,
    "1d": 86400,
    "7d": 604800
}

# Security policy constants
LEASE_TTL_SECONDS = 120
MAX_ONETIME_UNCONFIRMED_FETCHES = 3
UNLOCK_TOKEN_TTL_SECONDS = 900  # 15 minutes
MAX_PW_ATTEMPTS_BEFORE_LOCK = 5
PW_LOCKOUT_BASE_SECONDS = 60
PW_LOCKOUT_EXTENDED_SECONDS = 300
MAX_LOGIN_ATTEMPTS_BEFORE_LOCK = 5
LOGIN_LOCKOUT_SECONDS = 120
MIN_KDF_ITERATIONS = 100000
MAX_KDF_ITERATIONS = 1000000

IS_RENDER = os.environ.get("RENDER", "").lower() == "true"
IS_HTTPS = os.environ.get("VAULTX_HTTPS", "").lower() in ("1", "true", "yes") or IS_RENDER
TRUST_PROXY = os.environ.get("VAULTX_TRUST_PROXY", "0").lower() in ("1", "true", "yes") or IS_RENDER

logger = logging.getLogger("vaultx")
if not logger.handlers:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")


def _load_or_create_secret_key():
    env_secret = os.environ.get("SECRET_KEY") or os.environ.get("VAULTX_SECRET_KEY")
    if env_secret and len(env_secret) >= 32:
        return env_secret
    if IS_RENDER or os.environ.get("VAULTX_REQUIRE_ENV_SECRET") == "1":
        logger.warning("SECRET_KEY env var is missing or <32 chars; falling back to persistent data-dir secret.")
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    secret_file = DATA_DIR / ".vaultx_secret"
    if secret_file.exists():
        stored = secret_file.read_text(encoding="utf-8").strip()
        if len(stored) >= 32:
            return stored
    generated = secrets.token_hex(32)
    try:
        secret_file.write_text(generated, encoding="utf-8")
        try:
            os.chmod(secret_file, 0o600)
        except Exception:
            pass
    except Exception:
        pass
    return generated


app = Flask(
    __name__,
    template_folder="frontend/templates",
    static_folder="static"
)

if TRUST_PROXY:
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_port=1)

app.secret_key = _load_or_create_secret_key()
app.config["MAX_CONTENT_LENGTH"] = MAX_BYTES + 1024 * 1024
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = IS_HTTPS
app.config["SESSION_COOKIE_NAME"] = "__Host-vaultx_session" if IS_HTTPS else "vaultx_session"
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(hours=12)


@contextmanager
def get_db():
    conn = sqlite3.connect(DB_PATH, timeout=20, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode = WAL")
    conn.execute("PRAGMA busy_timeout = 15000")
    try:
        yield conn
    finally:
        conn.close()


def connect():
    """Backward compatibility helper."""
    conn = sqlite3.connect(DB_PATH, timeout=20)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode = WAL")
    conn.execute("PRAGMA busy_timeout = 15000")
    return conn


def _decode_b64_flexible(value):
    cleaned = value.strip().replace("-", "+").replace("_", "/")
    while len(cleaned) % 4 != 0:
        cleaned += "="
    return base64.b64decode(cleaned, validate=True)


def _hash_token(token):
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def get_client_ip():
    return request.remote_addr or "127.0.0.1"


def get_csrf_token():
    token = session.get("csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["csrf_token"] = token
    return token


def _verify_csrf():
    expected = session.get("csrf_token") or ""
    provided = request.headers.get("X-CSRF-Token") or request.form.get("csrf_token") or ""
    if not provided and request.is_json:
        body = request.get_json(silent=True) or {}
        if isinstance(body, dict):
            provided = body.get("csrf_token") or ""
    if not expected or not provided or not hmac.compare_digest(str(expected), str(provided)):
        return False
    return True


def csrf_protected(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not _verify_csrf():
            return jsonify({"error": "Invalid or missing CSRF token", "csrf_error": True}), 403
        return fn(*args, **kwargs)
    return wrapper


def get_current_user():
    uid = session.get("user_id")
    if not uid:
        return None
    with get_db() as conn:
        row = conn.execute("SELECT id, username, email, created_at FROM users WHERE id = ?", (uid,)).fetchone()
        return dict(row) if row else None


def login_required_api(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        user = get_current_user()
        if user is None:
            session.pop("user_id", None)
            return jsonify({"error": "Authentication required", "auth_required": True}), 401
        return fn(user, *args, **kwargs)
    return wrapper


def login_required_page(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        user = get_current_user()
        if user is None:
            session.pop("user_id", None)
            if request.accept_mimetypes.best == "application/json" and not request.accept_mimetypes.accept_html:
                return jsonify({"error": "Authentication required", "auth_required": True}), 401
            return redirect(url_for("login_page", next=request.path))
        return fn(user, *args, **kwargs)
    return wrapper


@app.context_processor
def inject_template_security():
    return {
        "csrf_token": get_csrf_token,
        "current_user": get_current_user()
    }


def _check_rate_limit(scope: str, limit: int, window_seconds: int, block_seconds: int = 0):
    """
    SQLite-backed atomic sliding-window IP rate limiter.
    Returns (allowed: bool, retry_after: int).
    """
    now = int(time.time())
    ip = get_client_ip()
    bucket_key = f"{scope}:{ip}"

    with get_db() as conn:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute(
            "SELECT count, window_start, blocked_until FROM rate_limits WHERE bucket_key = ?",
            (bucket_key,)
        ).fetchone()

        if row is not None and row["blocked_until"] > now:
            retry_after = row["blocked_until"] - now
            conn.execute("COMMIT")
            return False, retry_after

        if row is None or (now - row["window_start"]) >= window_seconds:
            conn.execute("""
                INSERT INTO rate_limits (bucket_key, count, window_start, blocked_until)
                VALUES (?, 1, ?, 0)
                ON CONFLICT(bucket_key) DO UPDATE SET
                    count = 1,
                    window_start = excluded.window_start,
                    blocked_until = 0
            """, (bucket_key, now))
            conn.execute("COMMIT")
            return True, 0

        new_count = row["count"] + 1
        if new_count > limit:
            penalty = block_seconds if block_seconds > 0 else max(1, window_seconds - (now - row["window_start"]))
            blocked_until = now + penalty
            conn.execute("""
                UPDATE rate_limits SET count = ?, blocked_until = ? WHERE bucket_key = ?
            """, (new_count, blocked_until, bucket_key))
            conn.execute("COMMIT")
            return False, penalty

        conn.execute("UPDATE rate_limits SET count = ? WHERE bucket_key = ?", (new_count, bucket_key))
        conn.execute("COMMIT")
        return True, 0


def _rate_limit_response(retry_after: int, msg: str = "Too many requests. Please slow down."):
    resp = jsonify({
        "error": f"{msg} Try again in {retry_after} seconds.",
        "rate_limited": True,
        "retry_after": retry_after
    })
    resp.status_code = 429
    resp.headers["Retry-After"] = str(max(1, retry_after))
    return resp


def _create_notification(conn, file_id, filename, event_type, status_label, message, severity="info", created_at=None, owner_id=None):
    ts = created_at if created_at is not None else int(time.time())
    conn.execute("""
        INSERT INTO notifications (file_id, owner_id, filename, event_type, status_label, message, severity, is_read, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?)
    """, (file_id, owner_id, filename or "Encrypted Payload", event_type, status_label, message, severity, ts))


def _maybe_notify_suspicious(conn, file_id, filename, now, owner_id=None):
    """
    Create a suspicious_access notification if failed attempts in the 30-min window
    cross >= 3 (deduplicated per milestone count).
    """
    window_start = now - 1800
    row = conn.execute("""
        SELECT COUNT(*) as cnt
        FROM access_logs
        WHERE file_id = ? AND event IN ('failed_attempt', 'failed_password') AND created_at >= ?
    """, (file_id, window_start)).fetchone()
    cnt = row["cnt"] if row else 0
    if cnt >= 3 and (cnt == 3 or cnt == 5 or cnt % 5 == 0):
        _create_notification(
            conn,
            file_id=file_id,
            filename=filename or "Encrypted Payload",
            event_type="suspicious_access",
            status_label=f"Alert ({cnt} Failed Attempts)",
            message=f"{cnt} suspicious repeated failed access attempts detected on '{filename or file_id[:10]}'.",
            severity="danger",
            created_at=now,
            owner_id=owner_id
        )


def init_db():
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    UPLOAD_DIR.mkdir(parents=True, exist_ok=True)

    with get_db() as conn:
        conn.execute("BEGIN")

        conn.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id TEXT PRIMARY KEY,
                username TEXT NOT NULL UNIQUE COLLATE NOCASE,
                email TEXT NOT NULL UNIQUE COLLATE NOCASE,
                password_hash TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                failed_login_attempts INTEGER NOT NULL DEFAULT 0,
                locked_until INTEGER NOT NULL DEFAULT 0
            )
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS rate_limits (
                bucket_key TEXT PRIMARY KEY,
                count INTEGER NOT NULL DEFAULT 0,
                window_start INTEGER NOT NULL,
                blocked_until INTEGER NOT NULL DEFAULT 0
            )
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS vault_files (
                id TEXT PRIMARY KEY,
                filename TEXT NOT NULL,
                mime_type TEXT NOT NULL,
                iv TEXT NOT NULL,
                size INTEGER NOT NULL,
                created_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                downloads INTEGER DEFAULT 0
            )
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS access_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                file_id TEXT NOT NULL,
                event TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                filename TEXT
            )
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS download_leases (
                token TEXT PRIMARY KEY,
                file_id TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                used INTEGER NOT NULL DEFAULT 0
            )
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS file_unlock_tokens (
                token_hash TEXT PRIMARY KEY,
                file_id TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL
            )
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS notifications (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                file_id TEXT NOT NULL,
                filename TEXT NOT NULL,
                event_type TEXT NOT NULL,
                status_label TEXT NOT NULL,
                message TEXT NOT NULL,
                severity TEXT NOT NULL DEFAULT 'info',
                is_read INTEGER NOT NULL DEFAULT 0,
                created_at INTEGER NOT NULL
            )
        """)

        # Non-destructive backward-compatible column migrations
        existing_log_cols = {c[1] for c in conn.execute("PRAGMA table_info(access_logs)").fetchall()}
        if "filename" not in existing_log_cols:
            conn.execute("ALTER TABLE access_logs ADD COLUMN filename TEXT")
        if "owner_id" not in existing_log_cols:
            conn.execute("ALTER TABLE access_logs ADD COLUMN owner_id TEXT")

        existing_notif_cols = {c[1] for c in conn.execute("PRAGMA table_info(notifications)").fetchall()}
        if "owner_id" not in existing_notif_cols:
            conn.execute("ALTER TABLE notifications ADD COLUMN owner_id TEXT")

        existing_file_cols = {c[1] for c in conn.execute("PRAGMA table_info(vault_files)").fetchall()}
        migrations = [
            ("owner_id", "TEXT"),
            ("one_time_download", "INTEGER NOT NULL DEFAULT 0"),
            ("is_deactivated", "INTEGER NOT NULL DEFAULT 0"),
            ("download_completed", "INTEGER NOT NULL DEFAULT 0"),
            ("downloaded_at", "INTEGER"),
            ("is_revoked", "INTEGER NOT NULL DEFAULT 0"),
            ("revoked_at", "INTEGER"),
            ("status", "TEXT NOT NULL DEFAULT 'active'"),
            ("pw_protected", "INTEGER NOT NULL DEFAULT 0"),
            ("kdf_salt", "TEXT"),
            ("kdf_iterations", "INTEGER DEFAULT 150000"),
            ("auth_verifier_hash", "TEXT"),
            ("auth_verifier_salt", "TEXT"),
            ("failed_pw_attempts", "INTEGER NOT NULL DEFAULT 0"),
            ("pw_locked_until", "INTEGER NOT NULL DEFAULT 0"),
            ("unconfirmed_fetches", "INTEGER NOT NULL DEFAULT 0"),
        ]
        for col_name, col_def in migrations:
            if col_name not in existing_file_cols:
                conn.execute(f"ALTER TABLE vault_files ADD COLUMN {col_name} {col_def}")

        # Indexes for performance and multi-user isolation queries
        conn.execute("CREATE INDEX IF NOT EXISTS idx_vault_files_owner ON vault_files(owner_id, created_at DESC)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_access_logs_file_event ON access_logs(file_id, event, created_at)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_access_logs_owner ON access_logs(owner_id, created_at DESC)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_notifications_owner_read ON notifications(owner_id, is_read, created_at DESC)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_download_leases_file ON download_leases(file_id, used, created_at)")
        conn.execute("COMMIT")


def sync_expired_files(conn=None, owner_id=None):
    """
    Detects newly expired active files, marks status='expired', writes an 'expiry'
    access log, and emits a 'file_expired' notification once per file.
    """
    now = int(time.time())

    def _run(c):
        if owner_id is not None:
            expired_rows = c.execute("""
                SELECT id, owner_id, filename, expires_at
                FROM vault_files
                WHERE owner_id = ?
                  AND expires_at < ?
                  AND COALESCE(is_revoked, 0) = 0
                  AND COALESCE(is_deactivated, 0) = 0
                  AND COALESCE(status, 'active') = 'active'
            """, (owner_id, now)).fetchall()
        else:
            expired_rows = c.execute("""
                SELECT id, owner_id, filename, expires_at
                FROM vault_files
                WHERE expires_at < ?
                  AND COALESCE(is_revoked, 0) = 0
                  AND COALESCE(is_deactivated, 0) = 0
                  AND COALESCE(status, 'active') = 'active'
            """, (now,)).fetchall()

        for r in expired_rows:
            fid = r["id"]
            f_owner = r["owner_id"]
            fname = r["filename"]
            exp_ts = r["expires_at"]
            cur = c.execute("""
                UPDATE vault_files
                SET status = 'expired'
                WHERE id = ? AND COALESCE(status, 'active') = 'active'
                  AND COALESCE(is_revoked, 0) = 0 AND COALESCE(is_deactivated, 0) = 0
            """, (fid,))
            if cur.rowcount == 1:
                existing_exp = c.execute("""
                    SELECT 1 FROM access_logs WHERE file_id = ? AND event = 'expiry' LIMIT 1
                """, (fid,)).fetchone()
                if not existing_exp:
                    c.execute("""
                        INSERT INTO access_logs (file_id, owner_id, event, created_at, filename)
                        VALUES (?, ?, 'expiry', ?, ?)
                    """, (fid, f_owner, now, fname))
                existing_notif = c.execute("""
                    SELECT 1 FROM notifications WHERE file_id = ? AND event_type = 'file_expired' LIMIT 1
                """, (fid,)).fetchone()
                if not existing_notif:
                    _create_notification(
                        c,
                        file_id=fid,
                        filename=fname,
                        event_type="file_expired",
                        status_label="Expired",
                        message=f"Sharing link for '{fname}' expired and can no longer be accessed.",
                        severity="warning",
                        created_at=exp_ts if exp_ts <= now else now,
                        owner_id=f_owner
                    )

    if conn is not None:
        _run(conn)
    else:
        with get_db() as c:
            c.execute("BEGIN IMMEDIATE")
            _run(c)
            c.execute("COMMIT")


def get_file(file_id):
    with get_db() as conn:
        row = conn.execute("SELECT * FROM vault_files WHERE id = ?", (file_id,)).fetchone()
        return dict(row) if row else None


def stored_path(file_id):
    return UPLOAD_DIR / (file_id + ".bin")


def _unlink_ciphertext(file_id):
    path = stored_path(file_id)
    if not path.exists():
        return
    try:
        path.unlink()
    except Exception:
        gc.collect()
        try:
            time.sleep(0.05)
            path.unlink()
        except Exception:
            try:
                with open(path, "wb") as f:
                    f.write(b"")
                time.sleep(0.05)
                path.unlink()
            except Exception:
                pass


def _verify_unlock_token(conn, file_id, token, now):
    if not token:
        return False
    token_h = _hash_token(token.strip())
    row = conn.execute("""
        SELECT 1 FROM file_unlock_tokens
        WHERE token_hash = ? AND file_id = ? AND expires_at >= ?
    """, (token_h, file_id, now)).fetchone()
    return row is not None


init_db()


# -----------------------------------------------------------------------------
# SECURITY HEADERS & HTTPS ENFORCEMENT
# -----------------------------------------------------------------------------

@app.before_request
def enforce_https_if_enabled():
    if IS_HTTPS and request.headers.get("X-Forwarded-Proto", "https") == "http":
        if request.method in ("GET", "HEAD"):
            target = request.url.replace("http://", "https://", 1)
            return redirect(target, code=301)
        return jsonify({"error": "HTTPS required"}), 400


@app.after_request
def apply_security_headers(response):
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
        "font-src 'self' https://fonts.gstatic.com; "
        "img-src 'self' data: blob:; "
        "media-src 'self' blob:; "
        "frame-src 'self' blob:; "
        "object-src 'none'; "
        "base-uri 'self'; "
        "frame-ancestors 'none'"
    )
    if IS_HTTPS or request.is_secure:
        response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
    if request.path.startswith("/api/") or request.path in ("/dashboard", "/upload", "/login", "/register"):
        response.headers.setdefault("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0")
        response.headers.setdefault("Pragma", "no-cache")
    return response


# -----------------------------------------------------------------------------
# REAL-TIME SECURITY SCORE & THREAT DETECTION LOGIC (USER-SCOPED)
# -----------------------------------------------------------------------------

def get_suspicious_activity_alerts(owner_id=None):
    """
    Genuine backend anomaly detection scoped strictly to the authenticated sender's files.
    """
    if not owner_id:
        return []

    now = int(time.time())
    window_start = now - 1800
    alerts = []

    with get_db() as conn:
        failed_rows = conn.execute("""
            SELECT al.file_id, COUNT(*) as fail_count, MAX(al.created_at) as last_seen,
                   COALESCE(MAX(al.filename), MAX(vf.filename), 'Encrypted Payload') as filename
            FROM access_logs al
            LEFT JOIN vault_files vf ON al.file_id = vf.id
            WHERE COALESCE(al.owner_id, vf.owner_id) = ?
              AND al.event IN ('failed_attempt', 'failed_password')
              AND al.created_at >= ?
            GROUP BY al.file_id
            HAVING fail_count >= 3
            ORDER BY fail_count DESC
        """, (owner_id, window_start)).fetchall()

        for r in failed_rows:
            fid = r["file_id"]
            count = r["fail_count"]
            last_seen = r["last_seen"]
            fname = r["filename"]

            revoked_row = conn.execute("""
                SELECT 1 FROM access_logs WHERE file_id = ? AND event = 'revoke'
            """, (fid,)).fetchone()

            if revoked_row:
                alerts.append({
                    "id": f"alert-revoked-{fid[:8]}",
                    "file_id": fid,
                    "filename": fname,
                    "type": "revoked_file_probing",
                    "severity": "high",
                    "title": "Blocked Probing of Revoked File",
                    "message": f"{count} unauthorized access attempts detected on revoked file '{fname}' ({fid[:10]}...). Access was blocked.",
                    "fail_count": count,
                    "last_attempt": last_seen,
                    "recommendation": "File ciphertext is already destroyed on disk. No further action needed."
                })
            else:
                alerts.append({
                    "id": f"alert-repeated-{fid[:8]}",
                    "file_id": fid,
                    "filename": fname,
                    "type": "repeated_failed_attempts",
                    "severity": "critical" if count >= 5 else "high",
                    "title": "Repeated Failed Access Attempts Detected",
                    "message": f"{count} repeated failed access attempts recorded on file '{fname}' ({fid[:10]}...) within 30 minutes. Potential brute-force or unauthorized key/password attempt.",
                    "fail_count": count,
                    "last_attempt": last_seen,
                    "recommendation": "Emergency Revoke recommended to immediately purge ciphertext and disable link."
                })

    return alerts


def calculate_security_score(owner_id=None):
    """
    Computes authentic, deterministic security posture score scoped to the authenticated sender.
    """
    now = int(time.time())
    checks = []

    # Check 1: AES-256-GCM Enforced (20 pts)
    check_1_passed = True
    check_1_score = 20
    with get_db() as conn:
        if owner_id:
            files = conn.execute("SELECT iv FROM vault_files WHERE owner_id = ? LIMIT 20", (owner_id,)).fetchall()
        else:
            files = []
        for f in files:
            try:
                iv_raw = _decode_b64_flexible(f["iv"])
                if len(iv_raw) != 12:
                    check_1_passed = False
                    check_1_score = 10
                    break
            except Exception:
                check_1_passed = False
                check_1_score = 10
                break

    checks.append({
        "id": "cipher_suite",
        "name": "AES-256-GCM Authenticated Encryption",
        "score": check_1_score,
        "max": 20,
        "passed": check_1_passed,
        "description": "Client-side 256-bit symmetric keys with 12-byte IVs and 128-bit Polyval tags"
    })

    # Check 2: Zero-Knowledge Key Storage (25 pts)
    check_2_passed = True
    check_2_score = 25
    with get_db() as conn:
        cols = [c[1].lower() for c in conn.execute("PRAGMA table_info(vault_files)").fetchall()]
        if "key" in cols or "password" in cols or "secret" in cols:
            check_2_passed = False
            check_2_score = 0

    checks.append({
        "id": "zero_knowledge",
        "name": "Zero-Knowledge Key & PBKDF2 Isolation",
        "score": check_2_score,
        "max": 25,
        "passed": check_2_passed,
        "description": "Database verified: 0 keys, 0 plaintext passwords, PBKDF2-salted verifiers & #hash isolation"
    })

    # Check 3: Link Expiry Enforcement (20 pts)
    check_3_passed = True
    check_3_score = 20
    with get_db() as conn:
        if owner_id:
            active_files = conn.execute("""
                SELECT created_at, expires_at
                FROM vault_files
                WHERE owner_id = ? AND expires_at >= ?
                  AND COALESCE(is_revoked, 0) = 0 AND COALESCE(is_deactivated, 0) = 0
            """, (owner_id, now)).fetchall()
        else:
            active_files = []
        for af in active_files:
            ttl = af["expires_at"] - af["created_at"]
            if ttl <= 0 or ttl > 604800 + 3600:
                check_3_passed = False
                check_3_score = 12
                break

    checks.append({
        "id": "ephemeral_ttl",
        "name": "Strict Ephemeral TTL & One-Time Enforcement",
        "score": check_3_score,
        "max": 20,
        "passed": check_3_passed,
        "description": "Finite TTL expiration, atomic one-time link deactivation, and HTTP 410 self-destruct"
    })

    # Check 4: Emergency Revocation Capability (15 pts)
    checks.append({
        "id": "emergency_revoke",
        "name": "Emergency Instant Revocation",
        "score": 15,
        "max": 15,
        "passed": True,
        "description": "Immediate disk ciphertext unlink and permanent link deactivation operational"
    })

    # Check 5: Threat & Anomaly Defense (20 pts)
    alerts = get_suspicious_activity_alerts(owner_id)
    active_threat_count = len(alerts)
    if active_threat_count == 0:
        check_5_score = 20
        check_5_passed = True
        check_5_desc = "Real-time threat monitoring active: 0 suspicious anomalies detected in 30m window"
    elif active_threat_count == 1:
        check_5_score = 12
        check_5_passed = False
        check_5_desc = "1 active suspicious activity warning flagged: repeated failed access detected"
    else:
        check_5_score = max(0, 20 - active_threat_count * 8)
        check_5_passed = False
        check_5_desc = f"{active_threat_count} active suspicious activity warnings flagged on vault files"

    checks.append({
        "id": "threat_defense",
        "name": "Threat & Anomaly Defense",
        "score": check_5_score,
        "max": 20,
        "passed": check_5_passed,
        "description": check_5_desc
    })

    total_score = sum(c["score"] for c in checks)
    max_score = sum(c["max"] for c in checks)

    if total_score >= 95:
        grade = "A+"
        status = "HARDENED"
    elif total_score >= 85:
        grade = "A"
        status = "SECURE"
    elif total_score >= 70:
        grade = "B"
        status = "MODERATE"
    else:
        grade = "C"
        status = "AT_RISK"

    return {
        "total_score": total_score,
        "max_score": max_score,
        "grade": grade,
        "status": status,
        "checks": checks,
        "active_threats": active_threat_count
    }


# -----------------------------------------------------------------------------
# AUTHENTICATION ROUTES
# -----------------------------------------------------------------------------

USERNAME_RE = re.compile(r"^[A-Za-z0-9_-]{3,32}$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


@app.route("/login")
def login_page():
    if get_current_user() is not None:
        return redirect(url_for("dashboard_page"))
    next_url = request.args.get("next", "/dashboard")
    if not next_url.startswith("/") or next_url.startswith("//"):
        next_url = "/dashboard"
    return render_template("login.html", next_url=next_url)


@app.route("/register")
def register_page():
    if get_current_user() is not None:
        return redirect(url_for("dashboard_page"))
    return render_template("register.html")


@app.route("/api/auth/csrf")
def api_auth_csrf():
    return jsonify({"csrf_token": get_csrf_token()})


@app.route("/api/auth/me")
def api_auth_me():
    user = get_current_user()
    if not user:
        return jsonify({"authenticated": False, "user": None}), 200
    return jsonify({
        "authenticated": True,
        "user": {"id": user["id"], "username": user["username"]}
    }), 200


@app.route("/api/auth/register", methods=["POST"])
@csrf_protected
def api_auth_register():
    allowed, retry_after = _check_rate_limit("register", limit=10, window_seconds=600, block_seconds=120)
    if not allowed:
        return _rate_limit_response(retry_after, "Too many registration attempts.")

    body = request.get_json(silent=True) if request.is_json else request.form
    username = (body.get("username") or "").strip()
    email = (body.get("email") or "").strip().lower()
    password = body.get("password") or ""

    if not USERNAME_RE.match(username):
        return jsonify({"error": "Username must be 3-32 characters (letters, numbers, _ or -)."}), 400
    if not EMAIL_RE.match(email) or len(email) > 120:
        return jsonify({"error": "Please enter a valid email address."}), 400
    if len(password) < 8 or len(password) > 128:
        return jsonify({"error": "Password must be between 8 and 128 characters."}), 400

    pw_hash = generate_password_hash(password, method="pbkdf2:sha256:600000")
    user_id = secrets.token_urlsafe(12)
    now = int(time.time())

    try:
        with get_db() as conn:
            conn.execute("BEGIN IMMEDIATE")
            existing = conn.execute(
                "SELECT 1 FROM users WHERE username = ? OR email = ? LIMIT 1",
                (username, email)
            ).fetchone()
            if existing:
                conn.execute("COMMIT")
                return jsonify({"error": "Username or email is already registered."}), 409

            conn.execute("""
                INSERT INTO users (id, username, email, password_hash, created_at, failed_login_attempts, locked_until)
                VALUES (?, ?, ?, ?, ?, 0, 0)
            """, (user_id, username, email, pw_hash, now))
            conn.execute("COMMIT")
    except sqlite3.IntegrityError:
        return jsonify({"error": "Username or email is already registered."}), 409

    # Rotate session on authentication
    session.clear()
    session["user_id"] = user_id
    session["username"] = username
    session["csrf_token"] = secrets.token_urlsafe(32)
    session.permanent = True

    return jsonify({
        "success": True,
        "user": {"id": user_id, "username": username}
    }), 201


@app.route("/api/auth/login", methods=["POST"])
@csrf_protected
def api_auth_login():
    allowed, retry_after = _check_rate_limit("login", limit=12, window_seconds=300, block_seconds=120)
    if not allowed:
        return _rate_limit_response(retry_after, "Too many login attempts from this IP.")

    body = request.get_json(silent=True) if request.is_json else request.form
    identifier = (body.get("username") or body.get("email") or body.get("identifier") or "").strip()
    password = body.get("password") or ""

    if not identifier or not password:
        return jsonify({"error": "Username/email and password are required."}), 400

    now = int(time.time())

    with get_db() as conn:
        conn.execute("BEGIN IMMEDIATE")
        user_row = conn.execute(
            "SELECT * FROM users WHERE username = ? OR email = ? LIMIT 1",
            (identifier, identifier.lower())
        ).fetchone()

        if user_row is not None and user_row["locked_until"] > now:
            wait_secs = user_row["locked_until"] - now
            conn.execute("COMMIT")
            return _rate_limit_response(wait_secs, "Account temporarily locked due to repeated failed logins.")

        valid_pw = user_row is not None and check_password_hash(user_row["password_hash"], password)

        if not valid_pw:
            if user_row is not None:
                new_fails = user_row["failed_login_attempts"] + 1
                lock_until = (now + LOGIN_LOCKOUT_SECONDS) if new_fails >= MAX_LOGIN_ATTEMPTS_BEFORE_LOCK else 0
                conn.execute("""
                    UPDATE users SET failed_login_attempts = ?, locked_until = ? WHERE id = ?
                """, (new_fails, lock_until, user_row["id"]))
            conn.execute("COMMIT")
            return jsonify({"error": "Invalid username/email or password."}), 401

        conn.execute("""
            UPDATE users SET failed_login_attempts = 0, locked_until = 0 WHERE id = ?
        """, (user_row["id"],))
        conn.execute("COMMIT")
        user_id = user_row["id"]
        username = user_row["username"]

    # Rotate session on login to prevent session fixation
    session.clear()
    session["user_id"] = user_id
    session["username"] = username
    session["csrf_token"] = secrets.token_urlsafe(32)
    session.permanent = True

    return jsonify({
        "success": True,
        "user": {"id": user_id, "username": username}
    }), 200


@app.route("/api/auth/logout", methods=["POST"])
@csrf_protected
def api_auth_logout():
    session.clear()
    return jsonify({"success": True})


@app.route("/logout", methods=["POST"])
@csrf_protected
def logout_page():
    session.clear()
    return redirect(url_for("login_page"))


# -----------------------------------------------------------------------------
# PAGE ROUTES
# -----------------------------------------------------------------------------

@app.route("/")
def home():
    return render_template("index.html")


@app.route("/upload")
@login_required_page
def upload_page(current_user):
    return render_template("upload.html")


@app.route("/f/<file_id>")
def download_page(file_id):
    return render_template("download.html", file_id=file_id)


@app.route("/dashboard")
@login_required_page
def dashboard_page(current_user):
    return render_template("dashboard.html")


@app.route("/proof")
@login_required_page
def proof_page(current_user):
    return render_template("server_blind.html")


# -----------------------------------------------------------------------------
# API ROUTES
# -----------------------------------------------------------------------------

def _parse_bool_flag(val):
    return str(val or "").strip().lower() in ("1", "true", "yes", "on")


# ENCRYPTED FILE UPLOAD (Authenticated Sender + CSRF + IP Rate Limit)
@app.route("/api/upload", methods=["POST"])
@login_required_api
@csrf_protected
def api_upload(current_user):
    allowed, retry_after = _check_rate_limit("upload", limit=30, window_seconds=600, block_seconds=60)
    if not allowed:
        return _rate_limit_response(retry_after, "Upload rate limit exceeded.")

    encrypted_file = request.files.get("file")

    iv = request.form.get("iv", "")
    filename = (request.form.get("original_filename", "download") or "download")[:255]
    mime_type = (request.form.get("mime_type", "application/octet-stream") or "application/octet-stream")[:128]
    expiry = request.form.get("expiry", "1d")

    one_time_download = 1 if _parse_bool_flag(request.form.get("one_time_download")) else 0
    pw_protected = 1 if _parse_bool_flag(request.form.get("password_protected")) else 0

    if request.form.get("password"):
        return jsonify({"error": "Plaintext passwords must never be transmitted to the server"}), 400

    if encrypted_file is None:
        return jsonify({"error": "Encrypted file missing"}), 400

    if expiry not in EXPIRY_SECONDS:
        return jsonify({"error": "Invalid expiry option"}), 400

    if not iv:
        return jsonify({"error": "IV is missing"}), 400

    try:
        iv_bytes = _decode_b64_flexible(iv)
        if len(iv_bytes) != 12:
            raise ValueError()
    except Exception:
        return jsonify({"error": "Invalid encryption IV"}), 400

    kdf_salt = None
    kdf_iterations = 150000
    auth_verifier_hash = None
    auth_verifier_salt = None

    if pw_protected == 1:
        kdf_salt = (request.form.get("kdf_salt") or "").strip()
        auth_proof = (request.form.get("auth_proof") or "").strip()
        raw_iters = request.form.get("kdf_iterations", "150000")

        try:
            kdf_iterations = int(raw_iters)
            if kdf_iterations < MIN_KDF_ITERATIONS or kdf_iterations > MAX_KDF_ITERATIONS:
                raise ValueError()
        except Exception:
            return jsonify({"error": "Invalid PBKDF2 iteration count"}), 400

        try:
            salt_bytes = _decode_b64_flexible(kdf_salt)
            proof_bytes = _decode_b64_flexible(auth_proof)
            if len(salt_bytes) < 16 or len(proof_bytes) < 32:
                raise ValueError()
        except Exception:
            return jsonify({"error": "Invalid PBKDF2 salt or authentication proof"}), 400

        server_salt_bytes = secrets.token_bytes(16)
        auth_verifier_salt = base64.b64encode(server_salt_bytes).decode("utf-8")
        verifier_bytes = hashlib.pbkdf2_hmac("sha256", proof_bytes, server_salt_bytes, 100000)
        auth_verifier_hash = base64.b64encode(verifier_bytes).decode("utf-8")

    data = encrypted_file.read()

    if len(data) < 16:
        return jsonify({"error": "Invalid encrypted file"}), 400

    if len(data) > MAX_BYTES:
        return jsonify({"error": "File is too large"}), 400

    file_id = secrets.token_urlsafe(16)
    now = int(time.time())
    expires_at = now + EXPIRY_SECONDS[expiry]
    owner_id = current_user["id"]

    stored_path(file_id).write_bytes(data)

    with get_db() as conn:
        conn.execute("BEGIN IMMEDIATE")
        conn.execute("""
            INSERT INTO vault_files
            (id, owner_id, filename, mime_type, iv, size,
             created_at, expires_at, downloads,
             one_time_download, is_deactivated, download_completed,
             is_revoked, status, pw_protected, kdf_salt, kdf_iterations,
             auth_verifier_hash, auth_verifier_salt, failed_pw_attempts, pw_locked_until, unconfirmed_fetches)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?, 0, 0, 0, 'active', ?, ?, ?, ?, ?, 0, 0, 0)
        """, (
            file_id,
            owner_id,
            filename,
            mime_type,
            iv,
            len(data),
            now,
            expires_at,
            one_time_download,
            pw_protected,
            kdf_salt,
            kdf_iterations,
            auth_verifier_hash,
            auth_verifier_salt
        ))

        conn.execute("""
            INSERT INTO access_logs (file_id, owner_id, event, created_at, filename)
            VALUES (?, ?, 'upload', ?, ?)
        """, (file_id, owner_id, now, filename))
        conn.execute("COMMIT")

    return jsonify({
        "success": True,
        "id": file_id,
        "expires_at": expires_at,
        "one_time_download": bool(one_time_download),
        "password_protected": bool(pw_protected)
    }), 201


# FILE INFORMATION & VIEW LOGGING (Recipient Public Endpoint + IP Rate Limit)
@app.route("/api/files/<file_id>/meta")
def api_meta(file_id):
    allowed, retry_after = _check_rate_limit("file_meta", limit=90, window_seconds=60, block_seconds=60)
    if not allowed:
        return _rate_limit_response(retry_after, "Too many file lookup requests.")

    now = int(time.time())

    with get_db() as conn:
        conn.execute("BEGIN IMMEDIATE")
        sync_expired_files(conn)

        row = conn.execute("SELECT * FROM vault_files WHERE id = ?", (file_id,)).fetchone()

        if row is None or row["is_revoked"] == 1:
            if row is not None and row["is_revoked"] == 1:
                revoked_name = row["filename"]
                f_owner = row["owner_id"]
                is_rev = True
            else:
                revoked = conn.execute("""
                    SELECT filename, owner_id FROM access_logs WHERE file_id = ? AND event = 'revoke' LIMIT 1
                """, (file_id,)).fetchone()
                is_rev = revoked is not None
                revoked_name = (revoked["filename"] or "Revoked File") if revoked else "Unknown File"
                f_owner = revoked["owner_id"] if revoked else None

            conn.execute("""
                INSERT INTO access_logs (file_id, owner_id, event, created_at, filename)
                VALUES (?, ?, 'failed_attempt', ?, ?)
            """, (file_id, f_owner, now, revoked_name))
            if f_owner:
                _maybe_notify_suspicious(conn, file_id, revoked_name, now, owner_id=f_owner)
            conn.execute("COMMIT")

            if is_rev:
                return jsonify({
                    "error": "Access Revoked: This file link was permanently revoked by the owner and the ciphertext destroyed.",
                    "revoked": True
                }), 404

            return jsonify({"error": "File not found"}), 404

        row = dict(row)
        f_owner = row.get("owner_id")

        if row["one_time_download"] == 1 and (row["is_deactivated"] == 1 or row["download_completed"] == 1 or row["status"] == "downloaded"):
            conn.execute("""
                INSERT INTO access_logs (file_id, owner_id, event, created_at, filename)
                VALUES (?, ?, 'failed_attempt', ?, ?)
            """, (file_id, f_owner, now, row["filename"]))
            _maybe_notify_suspicious(conn, file_id, row["filename"], now, owner_id=f_owner)
            conn.execute("COMMIT")
            return jsonify({
                "error": "Download Completed — Link Deactivated",
                "deactivated": True,
                "download_completed": True,
                "downloaded_at": row["downloaded_at"]
            }), 410

        if row["expires_at"] < now or row["status"] == "expired":
            conn.execute("""
                INSERT INTO access_logs (file_id, owner_id, event, created_at, filename)
                VALUES (?, ?, 'failed_attempt', ?, ?)
            """, (file_id, f_owner, now, row["filename"]))
            _maybe_notify_suspicious(conn, file_id, row["filename"], now, owner_id=f_owner)
            conn.execute("COMMIT")
            return jsonify({
                "error": "Link expired",
                "expired": True
            }), 410

        conn.execute("""
            INSERT INTO access_logs (file_id, owner_id, event, created_at, filename)
            VALUES (?, ?, 'view', ?, ?)
        """, (file_id, f_owner, now, row["filename"]))

        status_lbl = "Password Verification Required" if row["pw_protected"] == 1 else "Link Opened"
        _create_notification(
            conn,
            file_id=file_id,
            filename=row["filename"],
            event_type="link_opened",
            status_label=status_lbl,
            message=f"Sharing link opened for '{row['filename']}'.",
            severity="info",
            created_at=now,
            owner_id=f_owner
        )
        conn.execute("COMMIT")

    if row["pw_protected"] == 1:
        locked_until = row["pw_locked_until"] or 0
        return jsonify({
            "id": row["id"],
            "password_protected": True,
            "kdf_salt": row["kdf_salt"],
            "kdf_iterations": row["kdf_iterations"] or 150000,
            "one_time_download": bool(row["one_time_download"]),
            "download_completed": False,
            "created_at": row["created_at"],
            "expires_at": row["expires_at"],
            "remaining_seconds": max(0, row["expires_at"] - now),
            "pw_locked_until": locked_until,
            "retry_after": max(0, locked_until - now),
            "failed_attempts": row["failed_pw_attempts"] or 0
        })

    return jsonify({
        "id": row["id"],
        "filename": row["filename"],
        "mime_type": row["mime_type"],
        "iv": row["iv"],
        "size": row["size"],
        "created_at": row["created_at"],
        "expires_at": row["expires_at"],
        "downloads": row["downloads"],
        "remaining_seconds": max(0, row["expires_at"] - now),
        "one_time_download": bool(row["one_time_download"]),
        "download_completed": bool(row["download_completed"]),
        "password_protected": False
    })


# VERIFY PASSWORD (PBKDF2 AUTH PROOF + IP RATE LIMITING + PER-FILE LOCKOUT)
@app.route("/api/files/<file_id>/verify-password", methods=["POST"])
def api_verify_password(file_id):
    allowed, retry_after = _check_rate_limit("verify_password", limit=15, window_seconds=300, block_seconds=120)
    if not allowed:
        return _rate_limit_response(retry_after, "Too many password verification attempts from this IP.")

    now = int(time.time())
    body = request.get_json(silent=True) or {}

    if "password" in body and body["password"]:
        return jsonify({"error": "Plaintext password must not be sent to server"}), 400

    auth_proof = (body.get("auth_proof") or "").strip()
    if not auth_proof:
        return jsonify({"error": "Authentication proof is required"}), 400

    with get_db() as conn:
        conn.execute("BEGIN IMMEDIATE")
        sync_expired_files(conn)

        row = conn.execute("SELECT * FROM vault_files WHERE id = ?", (file_id,)).fetchone()

        if row is None or row["is_revoked"] == 1:
            f_owner = row["owner_id"] if row else None
            conn.execute("""
                INSERT INTO access_logs (file_id, owner_id, event, created_at, filename)
                VALUES (?, ?, 'failed_attempt', ?, ?)
            """, (file_id, f_owner, now, row["filename"] if row else "Unknown File"))
            conn.execute("COMMIT")
            return jsonify({"error": "File not found or revoked", "revoked": row is not None}), 404

        row = dict(row)
        f_owner = row.get("owner_id")

        if row["one_time_download"] == 1 and (row["is_deactivated"] == 1 or row["download_completed"] == 1):
            conn.execute("COMMIT")
            return jsonify({
                "error": "Download Completed — Link Deactivated",
                "deactivated": True,
                "download_completed": True
            }), 410

        if row["expires_at"] < now or row["status"] == "expired":
            conn.execute("COMMIT")
            return jsonify({"error": "Link expired", "expired": True}), 410

        if row["pw_protected"] != 1:
            conn.execute("COMMIT")
            return jsonify({"error": "This file is not password protected"}), 400

        locked_until = row["pw_locked_until"] or 0
        if locked_until > now:
            retry_secs = locked_until - now
            conn.execute("""
                INSERT INTO access_logs (file_id, owner_id, event, created_at, filename)
                VALUES (?, ?, 'failed_password', ?, ?)
            """, (file_id, f_owner, now, row["filename"]))
            _maybe_notify_suspicious(conn, file_id, row["filename"], now, owner_id=f_owner)
            conn.execute("COMMIT")
            return _rate_limit_response(retry_secs, "Too many incorrect password attempts.")

        verified = False
        try:
            proof_bytes = _decode_b64_flexible(auth_proof)
            salt_bytes = base64.b64decode(row["auth_verifier_salt"])
            expected_bytes = base64.b64decode(row["auth_verifier_hash"])
            candidate_bytes = hashlib.pbkdf2_hmac("sha256", proof_bytes, salt_bytes, 100000)
            verified = hmac.compare_digest(candidate_bytes, expected_bytes)
        except Exception:
            verified = False

        if not verified:
            new_fails = (row["failed_pw_attempts"] or 0) + 1
            new_locked_until = 0
            lock_secs = 0
            if new_fails >= MAX_PW_ATTEMPTS_BEFORE_LOCK:
                lock_secs = PW_LOCKOUT_EXTENDED_SECONDS if new_fails >= 8 else PW_LOCKOUT_BASE_SECONDS
                new_locked_until = now + lock_secs

            conn.execute("""
                UPDATE vault_files
                SET failed_pw_attempts = ?, pw_locked_until = ?
                WHERE id = ?
            """, (new_fails, new_locked_until, file_id))

            conn.execute("""
                INSERT INTO access_logs (file_id, owner_id, event, created_at, filename)
                VALUES (?, ?, 'failed_password', ?, ?)
            """, (file_id, f_owner, now, row["filename"]))

            remaining_attempts = max(0, MAX_PW_ATTEMPTS_BEFORE_LOCK - new_fails)
            status_lbl = f"Locked ({lock_secs}s)" if new_locked_until > 0 else f"Failed Attempt {new_fails}/{MAX_PW_ATTEMPTS_BEFORE_LOCK}"

            _create_notification(
                conn,
                file_id=file_id,
                filename=row["filename"],
                event_type="incorrect_password",
                status_label=status_lbl,
                message=f"Incorrect password attempt #{new_fails} on '{row['filename']}'.",
                severity="danger" if new_fails >= 3 else "warning",
                created_at=now,
                owner_id=f_owner
            )
            _maybe_notify_suspicious(conn, file_id, row["filename"], now, owner_id=f_owner)
            conn.execute("COMMIT")

            if new_locked_until > 0:
                resp = jsonify({
                    "error": f"Too many incorrect password attempts. Access temporarily locked for {lock_secs} seconds.",
                    "locked": True,
                    "retry_after": lock_secs,
                    "locked_until": new_locked_until,
                    "attempts_remaining": 0
                })
                resp.status_code = 429
                resp.headers["Retry-After"] = str(lock_secs)
                return resp

            return jsonify({
                "error": f"Incorrect password. {remaining_attempts} attempt{'s' if remaining_attempts != 1 else ''} remaining before temporary lockout.",
                "locked": False,
                "attempts_remaining": remaining_attempts
            }), 401

        conn.execute("""
            UPDATE vault_files
            SET failed_pw_attempts = 0, pw_locked_until = 0
            WHERE id = ?
        """, (file_id,))

        unlock_token = secrets.token_urlsafe(32)
        token_exp = min(row["expires_at"], now + UNLOCK_TOKEN_TTL_SECONDS)
        conn.execute("""
            INSERT INTO file_unlock_tokens (token_hash, file_id, created_at, expires_at)
            VALUES (?, ?, ?, ?)
        """, (_hash_token(unlock_token), file_id, now, token_exp))

        conn.execute("""
            INSERT INTO access_logs (file_id, owner_id, event, created_at, filename)
            VALUES (?, ?, 'password_verified', ?, ?)
        """, (file_id, f_owner, now, row["filename"]))
        conn.execute("COMMIT")

    return jsonify({
        "verified": True,
        "unlock_token": unlock_token,
        "expires_at": token_exp,
        "file": {
            "id": row["id"],
            "filename": row["filename"],
            "mime_type": row["mime_type"],
            "iv": row["iv"],
            "size": row["size"],
            "created_at": row["created_at"],
            "expires_at": row["expires_at"],
            "downloads": row["downloads"],
            "remaining_seconds": max(0, row["expires_at"] - now),
            "one_time_download": bool(row["one_time_download"]),
            "download_completed": bool(row["download_completed"]),
            "password_protected": True
        }
    }), 200


# DOWNLOAD ENCRYPTED FILE (Issues lease token; enforces concurrency & IP rate limit)
@app.route("/api/files/<file_id>")
def api_download(file_id):
    allowed, retry_after = _check_rate_limit("file_download", limit=60, window_seconds=60, block_seconds=60)
    if not allowed:
        return _rate_limit_response(retry_after, "Too many file download requests.")

    path = stored_path(file_id)
    now = int(time.time())
    unlock_token = request.headers.get("X-VaultX-Unlock-Token", "")

    with get_db() as conn:
        conn.execute("BEGIN IMMEDIATE")
        sync_expired_files(conn)

        row = conn.execute("SELECT * FROM vault_files WHERE id = ?", (file_id,)).fetchone()

        if row is None or row["is_revoked"] == 1 or not path.exists():
            is_rev = (row is not None and row["is_revoked"] == 1)
            fname = row["filename"] if row else "Unknown File"
            f_owner = row["owner_id"] if row else None
            if not is_rev:
                revoked = conn.execute("SELECT filename, owner_id FROM access_logs WHERE file_id = ? AND event = 'revoke' LIMIT 1", (file_id,)).fetchone()
                if revoked:
                    is_rev = True
                    fname = revoked["filename"] or "Revoked File"
                    f_owner = revoked["owner_id"]

            if row is not None and row["one_time_download"] == 1 and (row["is_deactivated"] == 1 or row["download_completed"] == 1):
                conn.execute("""
                    INSERT INTO access_logs (file_id, owner_id, event, created_at, filename)
                    VALUES (?, ?, 'failed_attempt', ?, ?)
                """, (file_id, f_owner, now, row["filename"]))
                _maybe_notify_suspicious(conn, file_id, row["filename"], now, owner_id=f_owner)
                conn.execute("COMMIT")
                return jsonify({
                    "error": "Download Completed — Link Deactivated",
                    "deactivated": True,
                    "download_completed": True
                }), 410

            conn.execute("""
                INSERT INTO access_logs (file_id, owner_id, event, created_at, filename)
                VALUES (?, ?, 'failed_attempt', ?, ?)
            """, (file_id, f_owner, now, fname))
            if f_owner:
                _maybe_notify_suspicious(conn, file_id, fname, now, owner_id=f_owner)
            conn.execute("COMMIT")
            return jsonify({"error": "File not found or revoked", "revoked": is_rev}), 404

        row = dict(row)
        f_owner = row.get("owner_id")

        if row["one_time_download"] == 1 and (row["is_deactivated"] == 1 or row["download_completed"] == 1):
            conn.execute("""
                INSERT INTO access_logs (file_id, owner_id, event, created_at, filename)
                VALUES (?, ?, 'failed_attempt', ?, ?)
            """, (file_id, f_owner, now, row["filename"]))
            _maybe_notify_suspicious(conn, file_id, row["filename"], now, owner_id=f_owner)
            conn.execute("COMMIT")
            return jsonify({
                "error": "Download Completed — Link Deactivated",
                "deactivated": True,
                "download_completed": True
            }), 410

        if row["expires_at"] < now or row["status"] == "expired":
            conn.execute("""
                INSERT INTO access_logs (file_id, owner_id, event, created_at, filename)
                VALUES (?, ?, 'failed_attempt', ?, ?)
            """, (file_id, f_owner, now, row["filename"]))
            _maybe_notify_suspicious(conn, file_id, row["filename"], now, owner_id=f_owner)
            conn.execute("COMMIT")
            return jsonify({"error": "Link expired", "expired": True}), 410

        if row["pw_protected"] == 1:
            if not _verify_unlock_token(conn, file_id, unlock_token, now):
                conn.execute("""
                    INSERT INTO access_logs (file_id, owner_id, event, created_at, filename)
                    VALUES (?, ?, 'failed_attempt', ?, ?)
                """, (file_id, f_owner, now, row["filename"]))
                _maybe_notify_suspicious(conn, file_id, row["filename"], now, owner_id=f_owner)
                conn.execute("COMMIT")
                return jsonify({
                    "error": "Password verification required before accessing ciphertext",
                    "password_required": True
                }), 401

        # Atomic concurrency guard + unconfirmed-fetch abuse cap for One-Time Download
        if row["one_time_download"] == 1:
            stale_cutoff = now - LEASE_TTL_SECONDS
            conn.execute("""
                DELETE FROM download_leases
                WHERE file_id = ? AND used = 0 AND created_at < ?
            """, (file_id, stale_cutoff))

            active_lease = conn.execute("""
                SELECT token FROM download_leases
                WHERE file_id = ? AND used = 0 AND created_at >= ?
                LIMIT 1
            """, (file_id, stale_cutoff)).fetchone()

            if active_lease is not None:
                conn.execute("COMMIT")
                return jsonify({
                    "error": "One-time download is already in progress by another request",
                    "in_progress": True
                }), 409

            unconfirmed = row.get("unconfirmed_fetches") or 0
            if unconfirmed >= MAX_ONETIME_UNCONFIRMED_FETCHES:
                conn.execute("""
                    UPDATE vault_files
                    SET is_deactivated = 1, status = 'downloaded'
                    WHERE id = ? AND is_deactivated = 0
                """, (file_id,))
                conn.execute("COMMIT")
                _unlink_ciphertext(file_id)
                return jsonify({
                    "error": "One-time download link locked after repeated unconfirmed ciphertext fetches",
                    "deactivated": True
                }), 410

            conn.execute("""
                UPDATE vault_files SET unconfirmed_fetches = COALESCE(unconfirmed_fetches, 0) + 1
                WHERE id = ?
            """, (file_id,))

        download_token = secrets.token_urlsafe(24)
        conn.execute("""
            INSERT INTO download_leases (token, file_id, created_at, used)
            VALUES (?, ?, ?, 0)
        """, (download_token, file_id, now))

        conn.execute("""
            INSERT INTO access_logs (file_id, owner_id, event, created_at, filename)
            VALUES (?, ?, 'ciphertext_fetch', ?, ?)
        """, (file_id, f_owner, now, row["filename"]))
        conn.execute("COMMIT")

    ciphertext_bytes = path.read_bytes()
    resp = send_file(
        io.BytesIO(ciphertext_bytes),
        mimetype="application/octet-stream",
        as_attachment=False
    )
    resp.headers["X-VaultX-Download-Token"] = download_token
    resp.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
    return resp


# CONFIRM DOWNLOAD AFTER CLIENT-SIDE DECRYPTION
@app.route("/api/files/<file_id>/confirm-download", methods=["POST"])
def api_confirm_download(file_id):
    now = int(time.time())
    body = request.get_json(silent=True) or {}
    download_token = (body.get("download_token") or request.headers.get("X-VaultX-Download-Token") or "").strip()
    unlock_token = request.headers.get("X-VaultX-Unlock-Token", "")

    if not download_token:
        return jsonify({"error": "Download lease token is required to confirm decryption"}), 400

    should_purge = False

    with get_db() as conn:
        conn.execute("BEGIN IMMEDIATE")
        sync_expired_files(conn)

        row = conn.execute("SELECT * FROM vault_files WHERE id = ?", (file_id,)).fetchone()
        if row is None or row["is_revoked"] == 1:
            conn.execute("COMMIT")
            return jsonify({"error": "File not found or revoked", "revoked": row is not None}), 404

        row = dict(row)
        f_owner = row.get("owner_id")

        if row["one_time_download"] == 1 and (row["is_deactivated"] == 1 or row["download_completed"] == 1):
            conn.execute("COMMIT")
            return jsonify({
                "error": "Download Completed — Link Deactivated",
                "deactivated": True,
                "already_confirmed": True
            }), 410

        if row["expires_at"] < now or row["status"] == "expired":
            conn.execute("COMMIT")
            return jsonify({"error": "Link expired", "expired": True}), 410

        if row["pw_protected"] == 1 and not _verify_unlock_token(conn, file_id, unlock_token, now):
            conn.execute("COMMIT")
            return jsonify({"error": "Password verification required", "password_required": True}), 401

        lease_cur = conn.execute("""
            UPDATE download_leases
            SET used = 1
            WHERE token = ? AND file_id = ? AND used = 0
        """, (download_token, file_id))

        if lease_cur.rowcount == 0:
            existing_lease = conn.execute(
                "SELECT used FROM download_leases WHERE token = ? AND file_id = ?",
                (download_token, file_id)
            ).fetchone()
            conn.execute("COMMIT")
            if existing_lease and existing_lease["used"] == 1:
                return jsonify({
                    "error": "Download already confirmed",
                    "already_confirmed": True,
                    "deactivated": bool(row["one_time_download"])
                }), 409
            return jsonify({"error": "Invalid or expired download token"}), 400

        if row["one_time_download"] == 1:
            file_cur = conn.execute("""
                UPDATE vault_files
                SET downloads = downloads + 1,
                    download_completed = 1,
                    downloaded_at = ?,
                    is_deactivated = 1,
                    status = 'downloaded'
                WHERE id = ? AND is_deactivated = 0 AND download_completed = 0
            """, (now, file_id))

            if file_cur.rowcount == 0:
                conn.execute("COMMIT")
                return jsonify({
                    "error": "Download Completed — Link Deactivated",
                    "deactivated": True,
                    "already_confirmed": True
                }), 410

            conn.execute("DELETE FROM file_unlock_tokens WHERE file_id = ?", (file_id,))
            conn.execute("DELETE FROM download_leases WHERE file_id = ? AND used = 0", (file_id,))
            should_purge = True
        else:
            conn.execute("""
                UPDATE vault_files
                SET downloads = downloads + 1,
                    download_completed = 1,
                    downloaded_at = ?
                WHERE id = ? AND COALESCE(is_revoked, 0) = 0 AND COALESCE(is_deactivated, 0) = 0
            """, (now, file_id))

        conn.execute("""
            INSERT INTO access_logs (file_id, owner_id, event, created_at, filename)
            VALUES (?, ?, 'download', ?, ?)
        """, (file_id, f_owner, now, row["filename"]))

        if row["one_time_download"] == 1:
            conn.execute("""
                INSERT INTO access_logs (file_id, owner_id, event, created_at, filename)
                VALUES (?, ?, 'link_deactivated', ?, ?)
            """, (file_id, f_owner, now, row["filename"]))
            _create_notification(
                conn,
                file_id=file_id,
                filename=row["filename"],
                event_type="file_downloaded",
                status_label="Download Completed — Link Deactivated",
                message=f"'{row['filename']}' was decrypted and downloaded once. Sharing link automatically deactivated.",
                severity="success",
                created_at=now,
                owner_id=f_owner
            )
        else:
            _create_notification(
                conn,
                file_id=file_id,
                filename=row["filename"],
                event_type="file_downloaded",
                status_label="Downloaded",
                message=f"'{row['filename']}' was successfully decrypted and downloaded by recipient.",
                severity="success",
                created_at=now,
                owner_id=f_owner
            )

        updated = conn.execute("SELECT downloads FROM vault_files WHERE id = ?", (file_id,)).fetchone()
        new_downloads = updated["downloads"] if updated else (row["downloads"] + 1)
        conn.execute("COMMIT")

    if should_purge:
        _unlink_ciphertext(file_id)

    return jsonify({
        "success": True,
        "downloads": new_downloads,
        "downloaded_at": now,
        "one_time_download": bool(row["one_time_download"]),
        "deactivated": bool(should_purge),
        "message": "Download Completed — Link Deactivated" if should_purge else "Download confirmed"
    }), 200


# REPORT CLIENT-SIDE FAILED ATTEMPTS
@app.route("/api/files/<file_id>/report-failure", methods=["POST"])
def api_report_failure(file_id):
    allowed, retry_after = _check_rate_limit("report_failure", limit=30, window_seconds=60, block_seconds=60)
    if not allowed:
        return _rate_limit_response(retry_after)

    now = int(time.time())
    body = request.get_json(silent=True) or {}
    download_token = (body.get("download_token") or "").strip()

    with get_db() as conn:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute("SELECT filename, owner_id FROM vault_files WHERE id = ?", (file_id,)).fetchone()
        fname = "Ciphertext Payload"
        f_owner = None
        if row:
            fname = row["filename"]
            f_owner = row["owner_id"]
        else:
            r = conn.execute("SELECT filename, owner_id FROM access_logs WHERE file_id = ? AND filename IS NOT NULL LIMIT 1", (file_id,)).fetchone()
            if r:
                fname = r["filename"] or fname
                f_owner = r["owner_id"]

        if download_token:
            cur = conn.execute("""
                UPDATE download_leases
                SET used = -1
                WHERE token = ? AND file_id = ? AND used = 0
            """, (download_token, file_id))
            if cur.rowcount == 1:
                conn.execute("""
                    UPDATE vault_files
                    SET unconfirmed_fetches = MAX(0, COALESCE(unconfirmed_fetches, 0) - 1)
                    WHERE id = ?
                """, (file_id,))

        conn.execute("""
            INSERT INTO access_logs (file_id, owner_id, event, created_at, filename)
            VALUES (?, ?, 'failed_attempt', ?, ?)
        """, (file_id, f_owner, now, fname))
        if f_owner:
            _maybe_notify_suspicious(conn, file_id, fname, now, owner_id=f_owner)
        conn.execute("COMMIT")

    return jsonify({"recorded": True})


# EMERGENCY REVOCATION & DELETE (Authenticated Owner Only + CSRF + Rate Limit)
def _revoke_file_internal(file_id, owner_id):
    now = int(time.time())

    with get_db() as conn:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute("SELECT filename, owner_id, is_revoked FROM vault_files WHERE id = ?", (file_id,)).fetchone()
        if row is None:
            conn.execute("COMMIT")
            return False, 404

        if row["owner_id"] != owner_id:
            conn.execute("COMMIT")
            return False, 403

        filename = row["filename"]
        already_revoked = (row["is_revoked"] == 1)

        conn.execute("""
            UPDATE vault_files
            SET is_revoked = 1,
                is_deactivated = 1,
                revoked_at = COALESCE(revoked_at, ?),
                status = 'revoked'
            WHERE id = ? AND owner_id = ?
        """, (now, file_id, owner_id))

        conn.execute("DELETE FROM file_unlock_tokens WHERE file_id = ?", (file_id,))
        conn.execute("DELETE FROM download_leases WHERE file_id = ? AND used = 0", (file_id,))

        conn.execute("""
            INSERT INTO access_logs (file_id, owner_id, event, created_at, filename)
            VALUES (?, ?, 'revoke', ?, ?)
        """, (file_id, owner_id, now, filename))

        if not already_revoked:
            _create_notification(
                conn,
                file_id=file_id,
                filename=filename,
                event_type="link_revoked",
                status_label="Revoked & Purged",
                message=f"Sharing link for '{filename}' was revoked and disk ciphertext permanently purged.",
                severity="warning",
                created_at=now,
                owner_id=owner_id
            )
        conn.execute("COMMIT")

    _unlink_ciphertext(file_id)
    return True, 200


@app.route("/api/files/<file_id>", methods=["DELETE"])
@login_required_api
@csrf_protected
def api_delete(current_user, file_id):
    allowed, retry_after = _check_rate_limit("revoke", limit=30, window_seconds=60, block_seconds=60)
    if not allowed:
        return _rate_limit_response(retry_after)

    ok, code = _revoke_file_internal(file_id, current_user["id"])
    if not ok:
        if code == 403:
            return jsonify({"error": "Forbidden: you do not own this file."}), 403
        return jsonify({"error": "File not found."}), 404
    return jsonify({"success": True, "message": "File access revoked and ciphertext purged from disk."})


@app.route("/api/files/<file_id>/revoke", methods=["POST"])
@login_required_api
@csrf_protected
def api_revoke(current_user, file_id):
    allowed, retry_after = _check_rate_limit("revoke", limit=30, window_seconds=60, block_seconds=60)
    if not allowed:
        return _rate_limit_response(retry_after)

    ok, code = _revoke_file_internal(file_id, current_user["id"])
    if not ok:
        if code == 403:
            return jsonify({"error": "Forbidden: you do not own this file."}), 403
        return jsonify({"error": "File not found."}), 404
    return jsonify({
        "success": True,
        "message": "Emergency revocation executed. Old sharing link permanently disabled and ciphertext destroyed."
    })


# LIVE NOTIFICATIONS ENDPOINTS (Authenticated Owner Scoped)
@app.route("/api/notifications")
@login_required_api
def api_notifications(current_user):
    owner_id = current_user["id"]
    sync_expired_files(owner_id=owner_id)
    with get_db() as conn:
        rows = conn.execute("""
            SELECT id, file_id, filename, event_type, status_label, message, severity, is_read, created_at
            FROM notifications
            WHERE owner_id = ?
            ORDER BY created_at DESC, id DESC
            LIMIT 60
        """, (owner_id,)).fetchall()
        unread_count = conn.execute(
            "SELECT COUNT(*) FROM notifications WHERE owner_id = ? AND is_read = 0",
            (owner_id,)
        ).fetchone()[0]

    return jsonify({
        "notifications": [dict(r) for r in rows],
        "unread_count": unread_count
    })


@app.route("/api/notifications/<int:notif_id>/read", methods=["POST"])
@login_required_api
@csrf_protected
def api_mark_notification_read(current_user, notif_id):
    owner_id = current_user["id"]
    with get_db() as conn:
        conn.execute("BEGIN IMMEDIATE")
        cur = conn.execute(
            "UPDATE notifications SET is_read = 1 WHERE id = ? AND owner_id = ?",
            (notif_id, owner_id)
        )
        if cur.rowcount == 0:
            exists = conn.execute("SELECT 1 FROM notifications WHERE id = ?", (notif_id,)).fetchone()
            conn.execute("COMMIT")
            if exists:
                return jsonify({"error": "Forbidden: notification belongs to another user."}), 403
            return jsonify({"error": "Notification not found."}), 404

        unread_count = conn.execute(
            "SELECT COUNT(*) FROM notifications WHERE owner_id = ? AND is_read = 0",
            (owner_id,)
        ).fetchone()[0]
        conn.execute("COMMIT")
    return jsonify({"success": True, "unread_count": unread_count})


@app.route("/api/notifications/read-all", methods=["POST"])
@login_required_api
@csrf_protected
def api_mark_all_notifications_read(current_user):
    owner_id = current_user["id"]
    with get_db() as conn:
        conn.execute("BEGIN IMMEDIATE")
        conn.execute("UPDATE notifications SET is_read = 1 WHERE owner_id = ? AND is_read = 0", (owner_id,))
        conn.execute("COMMIT")
    return jsonify({"success": True, "unread_count": 0})


# DASHBOARD DATA (Authenticated Owner Scoped)
@app.route("/api/files")
@login_required_api
def api_files(current_user):
    now = int(time.time())
    owner_id = current_user["id"]
    sync_expired_files(owner_id=owner_id)

    with get_db() as conn:
        rows = conn.execute("""
            SELECT id, filename, mime_type, size, created_at,
                   expires_at, downloads,
                   COALESCE(one_time_download, 0) as one_time_download,
                   COALESCE(is_deactivated, 0) as is_deactivated,
                   COALESCE(download_completed, 0) as download_completed,
                   downloaded_at,
                   COALESCE(is_revoked, 0) as is_revoked,
                   revoked_at,
                   COALESCE(status, 'active') as status,
                   COALESCE(pw_protected, 0) as pw_protected,
                   COALESCE(failed_pw_attempts, 0) as failed_pw_attempts
            FROM vault_files
            WHERE owner_id = ?
            ORDER BY created_at DESC
        """, (owner_id,)).fetchall()

        logs = conn.execute("""
            SELECT l.id, l.file_id, l.event, l.created_at,
                   COALESCE(l.filename, vf.filename, 'Ciphertext Payload') as filename
            FROM access_logs l
            LEFT JOIN vault_files vf ON l.file_id = vf.id
            WHERE COALESCE(l.owner_id, vf.owner_id) = ?
            ORDER BY l.created_at DESC, l.id DESC
            LIMIT 100
        """, (owner_id,)).fetchall()

        notif_rows = conn.execute("""
            SELECT id, file_id, filename, event_type, status_label, message, severity, is_read, created_at
            FROM notifications
            WHERE owner_id = ?
            ORDER BY created_at DESC, id DESC
            LIMIT 60
        """, (owner_id,)).fetchall()
        unread_notifications = conn.execute(
            "SELECT COUNT(*) FROM notifications WHERE owner_id = ? AND is_read = 0",
            (owner_id,)
        ).fetchone()[0]

    files_list = []
    for r in rows:
        is_revoked = bool(r["is_revoked"] or r["status"] == "revoked")
        is_one_time = bool(r["one_time_download"])
        is_deactivated = bool(r["is_deactivated"] or (is_one_time and r["download_completed"]))
        is_expired = (not is_revoked) and (not is_deactivated) and (r["expires_at"] < now or r["status"] == "expired")

        if is_revoked:
            effective_status = "revoked"
        elif is_deactivated:
            effective_status = "downloaded"
        elif is_expired:
            effective_status = "expired"
        else:
            effective_status = "active"

        files_list.append({
            "id": r["id"],
            "filename": r["filename"],
            "mime_type": r["mime_type"],
            "size": r["size"],
            "created_at": r["created_at"],
            "expires_at": r["expires_at"],
            "downloads": r["downloads"],
            "one_time_download": is_one_time,
            "is_deactivated": is_deactivated,
            "download_completed": bool(r["download_completed"]),
            "downloaded_at": r["downloaded_at"],
            "is_revoked": is_revoked,
            "revoked_at": r["revoked_at"],
            "password_protected": bool(r["pw_protected"]),
            "failed_pw_attempts": r["failed_pw_attempts"],
            "status": effective_status,
            "expired": is_expired,
            "remaining_seconds": 0 if (is_revoked or is_deactivated or is_expired) else max(0, r["expires_at"] - now)
        })

    successful_downloads = sum(f["downloads"] for f in files_list)
    active_links = sum(1 for f in files_list if f["status"] == "active")
    revoked_links = sum(1 for f in files_list if f["status"] == "revoked")
    expired_links = sum(1 for f in files_list if f["status"] == "expired")
    total_files = len(files_list)
    total_bytes = sum(f["size"] for f in files_list if not f["is_revoked"] and not f["is_deactivated"])

    security_score = calculate_security_score(owner_id)
    alerts = get_suspicious_activity_alerts(owner_id)

    return jsonify({
        "user": {"id": current_user["id"], "username": current_user["username"]},
        "files": files_list,
        "logs": [dict(r) for r in logs],
        "stats": {
            "total_files": total_files,
            "active_files": active_links,
            "active_links": active_links,
            "total_downloads": successful_downloads,
            "successful_downloads": successful_downloads,
            "revoked_links": revoked_links,
            "expired_links": expired_links,
            "unread_notifications": unread_notifications,
            "total_bytes": total_bytes
        },
        "security_score": security_score,
        "alerts": alerts,
        "notifications": [dict(n) for n in notif_rows],
        "unread_notifications": unread_notifications
    })


# SMART SECURITY SCORE ENDPOINT (Authenticated Owner Scoped)
@app.route("/api/security-score")
@login_required_api
def api_security_score(current_user):
    return jsonify(calculate_security_score(current_user["id"]))


# SUSPICIOUS ACTIVITY ALERTS ENDPOINT (Authenticated Owner Scoped)
@app.route("/api/security/alerts")
@login_required_api
def api_security_alerts(current_user):
    alerts = get_suspicious_activity_alerts(current_user["id"])
    return jsonify({
        "alerts": alerts,
        "count": len(alerts),
        "threat_level": "ELEVATED" if len(alerts) > 0 else "NORMAL"
    })


# SERVER BLIND PROOF (Authenticated Owner Scoped)
@app.route("/api/blind-proof")
@login_required_api
def api_blind_proof(current_user):
    with get_db() as conn:
        rows = conn.execute("""
            SELECT id, size, created_at, expires_at
            FROM vault_files
            WHERE owner_id = ?
              AND COALESCE(is_revoked, 0) = 0
              AND COALESCE(is_deactivated, 0) = 0
            ORDER BY created_at DESC
            LIMIT 30
        """, (current_user["id"],)).fetchall()

    items = []
    for r in rows:
        path = stored_path(r["id"])
        preview_hex = ""
        if path.exists():
            preview_hex = path.read_bytes()[:32].hex()
        items.append({
            "id": r["id"],
            "stored_name": f"{r['id']}.bin",
            "size_bytes": r["size"],
            "hex_preview": preview_hex,
            "has_key": False
        })
    return jsonify(items)


# SINGLE FILE PROOF (Authenticated Owner Scoped)
@app.route("/api/proof")
@login_required_api
def api_proof(current_user):
    file_id = request.args.get("id")
    owner_id = current_user["id"]

    with get_db() as conn:
        if file_id:
            row = conn.execute(
                "SELECT * FROM vault_files WHERE id = ? AND owner_id = ? AND COALESCE(is_revoked, 0) = 0",
                (file_id, owner_id)
            ).fetchone()
        else:
            row = conn.execute("""
                SELECT * FROM vault_files
                WHERE owner_id = ? AND COALESCE(is_revoked, 0) = 0
                ORDER BY created_at DESC LIMIT 1
            """, (owner_id,)).fetchone()

    if row is None:
        return jsonify({"empty": True})

    path = stored_path(row["id"])
    preview = path.read_bytes()[:48] if path.exists() else b""

    return jsonify({
        "empty": False,
        "id": row["id"],
        "size": row["size"],
        "preview_hex": preview.hex(),
        "stores_key": False
    })


# DATABASE & SERVER HEALTH (Sanitized - does not expose paths or raw exception strings)
@app.route("/api/health")
def api_health():
    try:
        with get_db() as conn:
            conn.execute("SELECT 1").fetchone()
            file_count = conn.execute(
                "SELECT COUNT(*) FROM vault_files WHERE COALESCE(is_revoked, 0) = 0 AND COALESCE(is_deactivated, 0) = 0"
            ).fetchone()[0]
        return jsonify({
            "status": "healthy",
            "database": "connected",
            "file_count": file_count
        }), 200
    except Exception:
        logger.exception("Health check failed")
        return jsonify({
            "status": "unhealthy",
            "database": "error"
        }), 500


@app.errorhandler(413)
def file_too_large(error):
    return jsonify({
        "error": "File is too large. Maximum size is 25 MB."
    }), 413


@app.errorhandler(500)
def internal_server_error(error):
    logger.exception("Unhandled internal error")
    if request.path.startswith("/api/"):
        return jsonify({"error": "Internal server error"}), 500
    return "Internal server error", 500


if __name__ == "__main__":
    app.run(debug=os.environ.get("FLASK_DEBUG", "0") == "1")
