import base64
import io
import os
import shutil
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

_PROJECT = Path(__file__).resolve().parent
_TMP_DIR = Path(tempfile.mkdtemp(prefix="vaultx_verify_"))
_TEST_DB = _TMP_DIR / "vaultx_verify.db"
_TEST_UP = _TMP_DIR / "uploads"
_TEST_UP.mkdir(parents=True, exist_ok=True)
if (_PROJECT / "vaultx.db").exists():
    shutil.copy2(_PROJECT / "vaultx.db", _TEST_DB)
os.environ["VAULTX_DB_PATH"] = str(_TEST_DB)
os.environ["VAULTX_UPLOAD_DIR"] = str(_TEST_UP)

from app import app, get_db as connect, stored_path  # noqa: E402


def verify_full_system_workflow():
    print("=" * 70)
    print("VAULTX HARDENED END-TO-END WORKFLOW VERIFICATION")
    print("=" * 70)

    sender = app.test_client()
    recipient = app.test_client()

    # Stage 0: Register & authenticate sender with CSRF protection
    csrf = sender.get("/api/auth/csrf").get_json()["csrf_token"]
    reg = sender.post(
        "/api/auth/register",
        json={"username": "verify_sender", "email": "verify@example.com", "password": "VerifyStrongPass!2026"},
        headers={"X-CSRF-Token": csrf}
    )
    assert reg.status_code == 201, f"Registration failed: {reg.status_code}"
    csrf = sender.get("/api/auth/csrf").get_json()["csrf_token"]

    # Stage 1: Client-side AES-256-GCM Encryption & Upload
    print("\n[STAGE 1] Client-side AES-256-GCM Encryption & Authenticated Upload...")
    original_secret = b"VAULTX_ZERO_KNOWLEDGE_SECRET_DOCUMENT_CONTENTS_2026_CONFIDENTIAL"
    original_filename = "financial_audit_2026.pdf"

    key = AESGCM.generate_key(bit_length=256)
    iv = os.urandom(12)
    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(iv, original_secret, None)

    iv_b64 = base64.b64encode(iv).decode("utf-8")
    key_b64 = base64.b64encode(key).decode("utf-8")

    upload_res = sender.post(
        "/api/upload",
        data={
            "file": (io.BytesIO(ciphertext), "encrypted.bin"),
            "iv": iv_b64,
            "original_filename": original_filename,
            "mime_type": "application/pdf",
            "expiry": "1d"
        },
        headers={"X-CSRF-Token": csrf}
    )
    assert upload_res.status_code == 201, f"Upload failed: {upload_res.status_code}"
    upload_data = upload_res.get_json()
    file_id = upload_data["id"]
    print(f"  -> File sealed successfully! ID: {file_id}")

    with connect() as conn:
        row = conn.execute("SELECT * FROM vault_files WHERE id = ?", (file_id,)).fetchone()
        assert row is not None
        assert key_b64 not in str(dict(row))
    print("  -> Verified: Zero keys stored in server database")

    # Stage 2: Secure Share Link & Dashboard Check
    print("\n[STAGE 2] Secure Sharing Link & Authenticated Dashboard Check...")
    dash_page = sender.get("/dashboard")
    assert dash_page.status_code == 200
    assert b"qrModal" not in dash_page.data
    print("  -> Verified: Authenticated dashboard loads with no QR modal")

    # Stage 3: Recipient Access & Metadata Retrieval
    print("\n[STAGE 3] Recipient Access & Metadata Verification...")
    meta_res = recipient.get(f"/api/files/{file_id}/meta")
    assert meta_res.status_code == 200
    meta_data = meta_res.get_json()
    assert meta_data["filename"] == original_filename

    # Stage 4: Download Encrypted Ciphertext
    print("\n[STAGE 4] Download Encrypted Ciphertext from Server...")
    dl_res = recipient.get(f"/api/files/{file_id}")
    assert dl_res.status_code == 200
    dl_token = dl_res.headers.get("X-VaultX-Download-Token")
    assert dl_token
    downloaded_ciphertext = dl_res.data
    dl_res.close()
    assert downloaded_ciphertext == ciphertext

    # Stage 5: Client-Side Decryption & Confirmation
    print("\n[STAGE 5] In-Browser Client Decryption & Confirmation...")
    decrypted_bytes = aesgcm.decrypt(iv, downloaded_ciphertext, None)
    assert decrypted_bytes == original_secret
    conf_res = recipient.post(f"/api/files/{file_id}/confirm-download", json={"download_token": dl_token})
    assert conf_res.status_code == 200
    print("  -> Verified: Download confirmed after client-side decryption")

    # Stage 6: Smart Security Score
    print("\n[STAGE 6] Smart Security Score Evaluation...")
    score_res = sender.get("/api/security-score")
    assert score_res.status_code == 200
    score_data = score_res.get_json()
    print(f"  -> Score: {score_data['total_score']}/{score_data['max_score']} ({score_data['grade']})")
    assert score_data["total_score"] >= 80

    # Stage 7: Emergency Revocation
    print("\n[STAGE 7] Emergency Revoke Execution...")
    fpath = stored_path(file_id)
    assert fpath.exists()
    revoke_res = sender.post(f"/api/files/{file_id}/revoke", headers={"X-CSRF-Token": csrf})
    assert revoke_res.status_code == 200
    assert not fpath.exists()
    assert recipient.get(f"/api/files/{file_id}/meta").status_code == 404
    assert recipient.get(f"/api/files/{file_id}").status_code == 404
    print("  -> Verified: Ciphertext purged and subsequent access rejected")

    # Stage 8: Suspicious Activity Alerts
    print("\n[STAGE 8] Suspicious Activity Alerts & Threat Defense...")
    for _ in range(3):
        recipient.get(f"/api/files/{file_id}/meta")
    alerts_data = sender.get("/api/security/alerts").get_json()
    assert alerts_data["count"] >= 1
    print(f"  -> Threat Defense status: {alerts_data['threat_level']} ({alerts_data['count']} alerts)")

    # Stage 9: Activity Timeline
    print("\n[STAGE 9] Activity Timeline & Audit Trail...")
    dash_data = sender.get("/api/files").get_json()
    events_for_file = [log["event"] for log in dash_data["logs"] if log["file_id"] == file_id]
    for expected in ["upload", "view", "download", "revoke", "failed_attempt"]:
        assert expected in events_for_file, f"Missing {expected} in {events_for_file}"

    print("\n" + "=" * 70)
    print("ALL 9 STAGES OF THE HARDENED WORKFLOW PASSED!")
    print("=" * 70)


if __name__ == "__main__":
    try:
        verify_full_system_workflow()
    finally:
        shutil.rmtree(_TMP_DIR, ignore_errors=True)
