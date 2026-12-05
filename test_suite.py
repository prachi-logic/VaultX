import base64
import hashlib
import io
import os
import shutil
import sqlite3
import tempfile
import threading
import time
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# Isolate test suite against a temporary copy of the real vaultx.db so existing
# production records and uploads are tested for non-destructive migration without pollution.
PROJECT_DIR = Path(__file__).resolve().parent
TEST_TMP_DIR = Path(tempfile.mkdtemp(prefix="vaultx_test_"))
TEST_DB_PATH = TEST_TMP_DIR / "vaultx_test.db"
TEST_UPLOAD_DIR = TEST_TMP_DIR / "uploads"
TEST_UPLOAD_DIR.mkdir(parents=True, exist_ok=True)

ORIG_DB = PROJECT_DIR / "vaultx.db"
if ORIG_DB.exists():
    shutil.copy2(ORIG_DB, TEST_DB_PATH)

os.environ["VAULTX_DB_PATH"] = str(TEST_DB_PATH)
os.environ["VAULTX_UPLOAD_DIR"] = str(TEST_UPLOAD_DIR)

from app import app, get_db as connect, stored_path  # noqa: E402


def derive_client_pbkdf2(password: str, salt_b64: str, iterations: int = 150000):
    """Simulates browser WebCrypto PBKDF2-HMAC-SHA256 512-bit split derivation."""
    salt_bytes = base64.b64decode(salt_b64)
    derived = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt_bytes, iterations, dklen=64)
    kek = derived[:32]
    auth_proof_b64 = base64.b64encode(derived[32:64]).decode("utf-8")
    return kek, auth_proof_b64


def get_csrf(client, remote_addr="127.0.0.1"):
    res = client.get("/api/auth/csrf", environ_base={"REMOTE_ADDR": remote_addr})
    token = res.get_json()["csrf_token"]
    res.close()
    return token


def register_and_login(client, username, email, password, remote_addr="127.0.0.1"):
    csrf = get_csrf(client, remote_addr=remote_addr)
    res = client.post(
        "/api/auth/register",
        json={"username": username, "email": email, "password": password},
        headers={"X-CSRF-Token": csrf},
        environ_base={"REMOTE_ADDR": remote_addr},
    )
    if res.status_code == 409:
        res.close()
        res = client.post(
            "/api/auth/login",
            json={"identifier": username, "password": password},
            headers={"X-CSRF-Token": csrf},
            environ_base={"REMOTE_ADDR": remote_addr},
        )
    data = res.get_json()
    status = res.status_code
    res.close()
    assert status in (200, 201), f"Auth failed for {username}: {status} {data}"
    return get_csrf(client, remote_addr=remote_addr), data["user"]["id"]


class VaultXTestSuite(unittest.TestCase):
    def setUp(self):
        self.client = app.test_client()
        self.csrf, self.user_id = register_and_login(
            self.client, "alice_sender", "alice@example.com", "AliceStrongPass!2026", remote_addr="10.0.0.10"
        )

    @classmethod
    def tearDownClass(cls):
        try:
            shutil.rmtree(TEST_TMP_DIR, ignore_errors=True)
        except Exception:
            pass

    def test_01_static_files(self):
        """Test all static CSS and JS routes return 200 OK."""
        static_urls = [
            "/static/css/style.css",
            "/static/js/encryption.js",
            "/static/js/upload.js",
            "/static/js/download.js",
            "/static/js/dashboard.js",
            "/static/js/proof.js",
            "/static/js/sharing.js",
        ]
        for url in static_urls:
            res = self.client.get(url)
            self.assertEqual(res.status_code, 200, f"Static URL {url} failed with {res.status_code}")
            res.close()

    def test_02_template_routes_and_authenticated_ui(self):
        """Test public and authenticated frontend page routes include expected UI and security headers."""
        anon = app.test_client()
        for page in ["/", "/login", "/register", "/f/dummyid123"]:
            res = anon.get(page)
            self.assertEqual(res.status_code, 200, f"Page {page} failed with {res.status_code}")
            self.assertEqual(res.headers.get("X-Content-Type-Options"), "nosniff")
            self.assertEqual(res.headers.get("X-Frame-Options"), "DENY")
            self.assertEqual(res.headers.get("Referrer-Policy"), "no-referrer")
            self.assertIn("default-src 'self'", res.headers.get("Content-Security-Policy", ""))
            res.close()

        # Logged-in users visiting /login redirect to /dashboard
        r_login = self.client.get("/login")
        self.assertEqual(r_login.status_code, 302)
        r_login.close()

        # Authenticated Upload Studio
        up_res = self.client.get("/upload")
        self.assertEqual(up_res.status_code, 200)
        for token in [b"upload-dropzone", b"uploadProgressBar", b"shareLinkInput", b"oneTimeToggle", b"passwordToggle", b"csrf-token"]:
            self.assertIn(token, up_res.data)
        up_res.close()

        # Download Page
        dl_res = self.client.get("/f/test12345")
        for token in [b"timerDays", b"timerHours", b"timerMins", b"timerSecs", b"AES-256-GCM Cryptographic Verification", b"passwordCard", b"deactivatedBanner"]:
            self.assertIn(token, dl_res.data)
        dl_res.close()

        # Authenticated Dashboard
        dash_res = self.client.get("/dashboard")
        self.assertEqual(dash_res.status_code, 200)
        for expected_id in [
            b"dashboard-search",
            b"security-score-section",
            b"security-score-val",
            b"threatAlertsSection",
            b"revokeModal",
            b"system-health-badge",
            b"stat-total-files",
            b"stat-total-downloads",
            b"stat-active-files",
            b"stat-revoked-links",
            b"stat-expired-links",
            b"stat-unread-notifications",
            b"notifBellBtn",
            b"notifPanel",
        ]:
            self.assertIn(expected_id, dash_res.data)
        self.assertNotIn(b"qrModal", dash_res.data)
        dash_res.close()

    def test_03_database_health_and_existing_records_preserved(self):
        """Test sanitized health endpoint and verify existing records survived schema migration."""
        res = self.client.get("/api/health")
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(data["status"], "healthy")
        self.assertEqual(data["database"], "connected")
        self.assertNotIn("storage_dir", data)
        res.close()

        if ORIG_DB.exists():
            orig_conn = sqlite3.connect(ORIG_DB)
            orig_files = orig_conn.execute("SELECT COUNT(*) FROM vault_files").fetchone()[0]
            orig_logs = orig_conn.execute("SELECT COUNT(*) FROM access_logs").fetchone()[0]
            orig_conn.close()

            with connect() as conn:
                migrated_files = conn.execute("SELECT COUNT(*) FROM vault_files").fetchone()[0]
                migrated_logs = conn.execute("SELECT COUNT(*) FROM access_logs").fetchone()[0]
            self.assertGreaterEqual(migrated_files, orig_files)
            self.assertGreaterEqual(migrated_logs, orig_logs)

    def test_04_unauthorized_dashboard_and_api_access_blocked(self):
        """Security Test: Unauthenticated callers must be blocked from dashboard and sensitive APIs."""
        anon = app.test_client()

        for page in ["/dashboard", "/upload", "/proof"]:
            r = anon.get(page)
            self.assertEqual(r.status_code, 302, f"Unauthenticated {page} should redirect to /login")
            self.assertIn("/login", r.headers.get("Location", ""))
            r.close()

        for api_get in ["/api/files", "/api/notifications", "/api/security-score", "/api/security/alerts", "/api/blind-proof", "/api/proof"]:
            r = anon.get(api_get)
            self.assertEqual(r.status_code, 401, f"Unauthenticated GET {api_get} must return 401")
            r.close()

        # State-changing endpoints without login must return 401
        r_up = anon.post("/api/upload", data={"iv": "MTIzNDU2Nzg5MDEy"})
        self.assertEqual(r_up.status_code, 401)
        r_up.close()

        r_rev = anon.post("/api/files/nonexistent/revoke")
        self.assertEqual(r_rev.status_code, 401)
        r_rev.close()

        r_del = anon.delete("/api/files/nonexistent")
        self.assertEqual(r_del.status_code, 401)
        r_del.close()

        r_read = anon.post("/api/notifications/1/read")
        self.assertEqual(r_read.status_code, 401)
        r_read.close()

    def test_05_csrf_protection_enforced(self):
        """Security Test: Authenticated state-changing requests without CSRF token must fail with 403."""
        bad_up = self.client.post("/api/upload", data={"iv": "MTIzNDU2Nzg5MDEy"})
        self.assertEqual(bad_up.status_code, 403)
        bad_up.close()

        bad_rev = self.client.post("/api/files/anyid/revoke")
        self.assertEqual(bad_rev.status_code, 403)
        bad_rev.close()

        bad_read_all = self.client.post("/api/notifications/read-all")
        self.assertEqual(bad_read_all.status_code, 403)
        bad_read_all.close()

    def test_06_cross_user_data_isolation(self):
        """Security Test: User B cannot view, revoke, or mark read User A's files/notifications/alerts."""
        iv_b64 = base64.b64encode(os.urandom(12)).decode("utf-8")
        up = self.client.post(
            "/api/upload",
            data={
                "file": (io.BytesIO(b"ALICE_PRIVATE_CIPHERTEXT_12345"), "encrypted.bin"),
                "iv": iv_b64,
                "original_filename": "alice_secret_contract.pdf",
                "expiry": "1d",
            },
            headers={"X-CSRF-Token": self.csrf},
        )
        self.assertEqual(up.status_code, 201)
        alice_fid = up.get_json()["id"]
        up.close()

        # Trigger a link_opened notification for Alice
        m = app.test_client().get(f"/api/files/{alice_fid}/meta")
        self.assertEqual(m.status_code, 200)
        m.close()

        alice_notifs = self.client.get("/api/notifications").get_json()["notifications"]
        alice_notif_id = next(n["id"] for n in alice_notifs if n["file_id"] == alice_fid)

        # Register & login as Bob in a separate client
        bob = app.test_client()
        bob_csrf, _ = register_and_login(
            bob, "bob_attacker", "bob@example.com", "BobStrongPass!2026", remote_addr="10.0.0.20"
        )

        # Bob's dashboard must NOT contain Alice's file, logs, or notifications
        bob_dash = bob.get("/api/files").get_json()
        self.assertFalse(any(f["id"] == alice_fid for f in bob_dash["files"]))
        self.assertFalse(any(l["file_id"] == alice_fid for l in bob_dash["logs"]))
        self.assertFalse(any(n["file_id"] == alice_fid for n in bob_dash["notifications"]))

        bob_notifs = bob.get("/api/notifications").get_json()["notifications"]
        self.assertFalse(any(n["file_id"] == alice_fid for n in bob_notifs))

        # Bob cannot mark Alice's notification as read
        bob_mark = bob.post(f"/api/notifications/{alice_notif_id}/read", headers={"X-CSRF-Token": bob_csrf})
        self.assertEqual(bob_mark.status_code, 403)
        bob_mark.close()

        # Bob cannot revoke or delete Alice's file
        bob_rev = bob.post(f"/api/files/{alice_fid}/revoke", headers={"X-CSRF-Token": bob_csrf})
        self.assertEqual(bob_rev.status_code, 403)
        bob_rev.close()

        bob_del = bob.delete(f"/api/files/{alice_fid}", headers={"X-CSRF-Token": bob_csrf})
        self.assertEqual(bob_del.status_code, 403)
        bob_del.close()

        # Bob cannot inspect Alice's file via blind-proof or /api/proof
        bob_bp = bob.get("/api/blind-proof").get_json()
        self.assertFalse(any(item["id"] == alice_fid for item in bob_bp))

        bob_p = bob.get(f"/api/proof?id={alice_fid}").get_json()
        self.assertTrue(bob_p["empty"])

        # Alice's file is still intact and Alice can revoke it
        alice_rev = self.client.post(f"/api/files/{alice_fid}/revoke", headers={"X-CSRF-Token": self.csrf})
        self.assertEqual(alice_rev.status_code, 200)
        alice_rev.close()

    def test_07_normal_upload_download_and_confirmation_workflow(self):
        """Normal upload -> meta -> download fetch -> AES-256-GCM decrypt -> confirm-download."""
        plaintext = b"NORMAL_VAULTX_PLAINTEXT_DOCUMENT_2026"
        key = AESGCM.generate_key(bit_length=256)
        iv = os.urandom(12)
        aesgcm = AESGCM(key)
        ciphertext = aesgcm.encrypt(iv, plaintext, None)
        iv_b64 = base64.b64encode(iv).decode("utf-8")

        upload_res = self.client.post(
            "/api/upload",
            data={
                "file": (io.BytesIO(ciphertext), "encrypted.bin"),
                "iv": iv_b64,
                "original_filename": "normal_doc.pdf",
                "mime_type": "application/pdf",
                "expiry": "1d",
            },
            headers={"X-CSRF-Token": self.csrf},
        )
        self.assertEqual(upload_res.status_code, 201)
        file_id = upload_res.get_json()["id"]
        upload_res.close()

        # Recipient accesses without sender session
        recip = app.test_client()
        meta_res = recip.get(f"/api/files/{file_id}/meta")
        self.assertEqual(meta_res.status_code, 200)
        meta_res.close()

        dl_res = recip.get(f"/api/files/{file_id}")
        self.assertEqual(dl_res.status_code, 200)
        dl_token = dl_res.headers.get("X-VaultX-Download-Token")
        self.assertTrue(dl_token)
        downloaded_ct = dl_res.data
        dl_res.close()

        with connect() as conn:
            row = conn.execute("SELECT downloads, download_completed FROM vault_files WHERE id = ?", (file_id,)).fetchone()
            self.assertEqual(row["downloads"], 0)
            self.assertEqual(row["download_completed"], 0)

        self.assertEqual(aesgcm.decrypt(iv, downloaded_ct, None), plaintext)

        conf_res = recip.post(f"/api/files/{file_id}/confirm-download", json={"download_token": dl_token})
        self.assertEqual(conf_res.status_code, 200)
        self.assertEqual(conf_res.get_json()["downloads"], 1)
        conf_res.close()

        dup_res = recip.post(f"/api/files/{file_id}/confirm-download", json={"download_token": dl_token})
        self.assertEqual(dup_res.status_code, 409)
        dup_res.close()

        self.client.delete(f"/api/files/{file_id}", headers={"X-CSRF-Token": self.csrf}).close()

    def test_08_one_time_download_and_12_thread_race_protection(self):
        """One-time download blocks concurrent race requests and permanently deactivates after 1 confirm."""
        plaintext = b"ONE_TIME_RACE_HARDENED_PAYLOAD"
        key = AESGCM.generate_key(bit_length=256)
        iv = os.urandom(12)
        ciphertext = AESGCM(key).encrypt(iv, plaintext, None)
        iv_b64 = base64.b64encode(iv).decode("utf-8")

        up = self.client.post(
            "/api/upload",
            data={
                "file": (io.BytesIO(ciphertext), "encrypted.bin"),
                "iv": iv_b64,
                "original_filename": "race_secret.txt",
                "expiry": "1d",
                "one_time_download": "true",
            },
            headers={"X-CSRF-Token": self.csrf},
        )
        self.assertEqual(up.status_code, 201)
        file_id = up.get_json()["id"]
        up.close()

        # Meta open must NOT deactivate
        m = app.test_client().get(f"/api/files/{file_id}/meta")
        self.assertEqual(m.status_code, 200)
        m.close()

        # 12 simultaneous GET requests -> exactly 1 succeeds, 11 get 409
        results = []
        lock = threading.Lock()
        barrier = threading.Barrier(12)

        def worker(idx):
            c = app.test_client()
            barrier.wait()
            r = c.get(f"/api/files/{file_id}", environ_base={"REMOTE_ADDR": f"10.1.0.{idx + 1}"})
            with lock:
                results.append((r.status_code, r.headers.get("X-VaultX-Download-Token"), r.data if r.status_code == 200 else None))
            r.close()

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(12)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        successes = [r for r in results if r[0] == 200]
        conflicts = [r for r in results if r[0] == 409]
        self.assertEqual(len(successes), 1)
        self.assertEqual(len(conflicts), 11)

        win_token = successes[0][1]
        self.assertEqual(AESGCM(key).decrypt(iv, successes[0][2], None), plaintext)

        # Simultaneous confirm-download attempts with winning token -> exactly 1 succeeds
        conf_results = []
        conf_barrier = threading.Barrier(4)

        def conf_worker():
            c = app.test_client()
            conf_barrier.wait()
            r = c.post(f"/api/files/{file_id}/confirm-download", json={"download_token": win_token})
            with lock:
                conf_results.append(r.status_code)
            r.close()

        cthreads = [threading.Thread(target=conf_worker) for _ in range(4)]
        for t in cthreads:
            t.start()
        for t in cthreads:
            t.join()

        self.assertEqual(conf_results.count(200), 1)
        self.assertFalse(stored_path(file_id).exists())

        # Any reuse fails with 410
        reuse_meta = app.test_client().get(f"/api/files/{file_id}/meta")
        self.assertEqual(reuse_meta.status_code, 410)
        reuse_meta.close()

    def test_09_password_protection_and_ip_rate_limiting(self):
        """
        Test PBKDF2 password gate, secret non-exposure, per-file lockout,
        AND IP-based rate limiting across multiple endpoints.
        """
        plaintext = b"PASSWORD_PROTECTED_HARDENED_SECRET"
        fek = AESGCM.generate_key(bit_length=256)
        iv = os.urandom(12)
        ciphertext = AESGCM(fek).encrypt(iv, plaintext, None)

        kdf_salt = base64.b64encode(os.urandom(16)).decode("utf-8")
        sender_pw = "VaultX-Str0ng!Pass"
        kek, auth_proof = derive_client_pbkdf2(sender_pw, kdf_salt, 150000)
        wrap_iv = os.urandom(12)
        wrapped_fek = AESGCM(kek).encrypt(wrap_iv, fek, None)

        up = self.client.post(
            "/api/upload",
            data={
                "file": (io.BytesIO(ciphertext), "encrypted.bin"),
                "iv": base64.b64encode(iv).decode("utf-8"),
                "original_filename": "pw_hardened.pdf",
                "expiry": "1d",
                "password_protected": "true",
                "kdf_salt": kdf_salt,
                "kdf_iterations": "150000",
                "auth_proof": auth_proof,
            },
            headers={"X-CSRF-Token": self.csrf},
        )
        self.assertEqual(up.status_code, 201)
        file_id = up.get_json()["id"]
        up.close()

        # Verify no secrets in DB or API response
        with connect() as conn:
            row_str = str(dict(conn.execute("SELECT * FROM vault_files WHERE id = ?", (file_id,)).fetchone()))
            self.assertNotIn(sender_pw, row_str)
            self.assertNotIn(auth_proof, row_str)
            self.assertNotIn(base64.b64encode(fek).decode("utf-8"), row_str)

        dash_str = str(self.client.get("/api/files").get_json())
        self.assertNotIn("auth_verifier_hash", dash_str)
        self.assertNotIn("auth_verifier_salt", dash_str)
        self.assertNotIn("password_hash", dash_str)

        # Attacker IP hits /verify-password across attempts -> triggers per-file 429 AND IP rate limit 429
        attacker = app.test_client()
        attacker_ip = "203.0.113.99"
        _, wrong_proof = derive_client_pbkdf2("WrongGuess!", kdf_salt, 150000)

        for i in range(4):
            r = attacker.post(
                f"/api/files/{file_id}/verify-password",
                json={"auth_proof": wrong_proof},
                environ_base={"REMOTE_ADDR": attacker_ip},
            )
            self.assertEqual(r.status_code, 401)
            r.close()

        r_lock = attacker.post(
            f"/api/files/{file_id}/verify-password",
            json={"auth_proof": wrong_proof},
            environ_base={"REMOTE_ADDR": attacker_ip},
        )
        self.assertEqual(r_lock.status_code, 429)
        self.assertIn("Retry-After", r_lock.headers)
        r_lock.close()

        # Verify IP-based rate limit also triggers on login brute force
        bf_client = app.test_client()
        bf_ip = "198.51.100.44"
        bf_csrf = get_csrf(bf_client, remote_addr=bf_ip)
        hit_429 = False
        for _ in range(15):
            r = bf_client.post(
                "/api/auth/login",
                json={"identifier": "nonexistent_user", "password": "BadPassword123"},
                headers={"X-CSRF-Token": bf_csrf},
                environ_base={"REMOTE_ADDR": bf_ip},
            )
            if r.status_code == 429:
                hit_429 = True
                self.assertIn("Retry-After", r.headers)
                r.close()
                break
            r.close()
        self.assertTrue(hit_429, "IP-based rate limit must return 429 on repeated login brute force")

        # Expire file lockout and verify legitimate recipient from clean IP succeeds
        with connect() as conn:
            conn.execute("UPDATE vault_files SET pw_locked_until = 0, failed_pw_attempts = 0 WHERE id = ?", (file_id,))

        recip = app.test_client()
        ok_res = recip.post(
            f"/api/files/{file_id}/verify-password",
            json={"auth_proof": auth_proof},
            environ_base={"REMOTE_ADDR": "10.0.0.88"},
        )
        self.assertEqual(ok_res.status_code, 200)
        unlock_token = ok_res.get_json()["unlock_token"]
        ok_res.close()

        dl_res = recip.get(
            f"/api/files/{file_id}",
            headers={"X-VaultX-Unlock-Token": unlock_token},
            environ_base={"REMOTE_ADDR": "10.0.0.88"},
        )
        self.assertEqual(dl_res.status_code, 200)
        dl_token = dl_res.headers.get("X-VaultX-Download-Token")
        ct = dl_res.data
        dl_res.close()

        unwrapped_fek = AESGCM(kek).decrypt(wrap_iv, wrapped_fek, None)
        self.assertEqual(AESGCM(unwrapped_fek).decrypt(iv, ct, None), plaintext)

        recip.post(
            f"/api/files/{file_id}/confirm-download",
            headers={"X-VaultX-Unlock-Token": unlock_token},
            json={"download_token": dl_token},
            environ_base={"REMOTE_ADDR": "10.0.0.88"},
        ).close()

        self.client.delete(f"/api/files/{file_id}", headers={"X-CSRF-Token": self.csrf}).close()

    def test_10_session_cookie_flags_and_expiry_notifications(self):
        """Test HttpOnly/SameSite session cookie attributes, expiry notifications, and alerts."""
        fresh = app.test_client()
        register_and_login(fresh, "carol_user", "carol@example.com", "CarolPass!2026", remote_addr="10.0.0.30")
        cookie_headers = [v for k, v in fresh.get("/api/files").headers.items() if k.lower() == "set-cookie"]
        # Trigger session touch via csrf or login cookie check
        login_csrf = get_csrf(fresh, remote_addr="10.0.0.30")
        login_res = fresh.post(
            "/api/auth/login",
            json={"identifier": "carol_user", "password": "CarolPass!2026"},
            headers={"X-CSRF-Token": login_csrf},
            environ_base={"REMOTE_ADDR": "10.0.0.30"},
        )
        set_cookies = login_res.headers.getlist("Set-Cookie")
        login_res.close()
        self.assertTrue(any("HttpOnly" in c and "SameSite=Lax" in c for c in set_cookies), f"Cookie flags missing: {set_cookies}")

        # Upload & expire file for Carol
        iv_b64 = base64.b64encode(os.urandom(12)).decode("utf-8")
        c_csrf = get_csrf(fresh, remote_addr="10.0.0.30")
        up = fresh.post(
            "/api/upload",
            data={
                "file": (io.BytesIO(b"CAROL_EXPIRY_CIPHERTEXT"), "encrypted.bin"),
                "iv": iv_b64,
                "original_filename": "carol_exp.txt",
                "expiry": "1h",
            },
            headers={"X-CSRF-Token": c_csrf},
            environ_base={"REMOTE_ADDR": "10.0.0.30"},
        )
        fid = up.get_json()["id"]
        up.close()

        with connect() as conn:
            conn.execute("UPDATE vault_files SET expires_at = ? WHERE id = ?", (int(time.time()) - 30, fid))

        notifs = fresh.get("/api/notifications").get_json()
        self.assertTrue(any(n["event_type"] == "file_expired" and n["file_id"] == fid for n in notifs["notifications"]))

        r_all = fresh.post("/api/notifications/read-all", headers={"X-CSRF-Token": c_csrf})
        self.assertEqual(r_all.status_code, 200)
        self.assertEqual(r_all.get_json()["unread_count"], 0)
        r_all.close()


if __name__ == "__main__":
    unittest.main()
