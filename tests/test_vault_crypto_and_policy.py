"""Isolated tests for AES-256-GCM Eufy Safe Vault blobs, custody chain integrity, and CLI privacy locks."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from eufy_mcp.connectors import connect_camera
from eufy_mcp.crypto import BLOB_MAGIC
from eufy_mcp.policy import PolicyLockedError, PolicyViolationError, load_policy, redact_text, save_policy
from eufy_mcp.vault import EufySafeVault


def test_encrypted_blob_custody_chain_and_tamper_detection(tmp_path: Path) -> None:
    vault = EufySafeVault(vault_dir=tmp_path / "vault", state_dir=tmp_path / "state")
    cam = connect_camera(vault, name="Porch Eufy", source_type="simulated_home", room="Front Porch")["camera"]
    secret_payload = b"CONFIDENTIAL_EUFY_FRAME_BYTES_0123456789"
    ev = vault.capture_event(
        camera_id=cam["camera_id"],
        raw_bytes=secret_payload,
        filename="porch_001.jpg",
        remote_id="rem-1",
        scene_summary="Delivery person at door",
    )
    blob_bytes = Path(ev["blob_path"]).read_bytes()
    assert blob_bytes.startswith(BLOB_MAGIC)
    assert secret_payload not in blob_bytes
    assert vault.read_decrypted_bytes(ev["event_id"]) == secret_payload

    chain_ok = vault.verify_custody_chain()
    assert chain_ok["valid"] is True
    assert chain_ok["chain_length"] >= 2

    # Tamper with custody log directly in SQLite and verify detection fails closed.
    conn = sqlite3.connect(str(vault.db_path))
    conn.execute("UPDATE custody_events SET action = 'TAMPERED' WHERE seq = 1")
    conn.commit()
    conn.close()

    chain_bad = vault.verify_custody_chain()
    assert chain_bad["valid"] is False
    assert chain_bad["broken_sequences"] == [1]


def test_privacy_policy_lock_ignore_and_redaction(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TWIN_ROSHI_HOME", str(tmp_path / "twin_home"))
    vault = EufySafeVault(vault_dir=tmp_path / "vault", state_dir=tmp_path / "state")
    save_policy(
        {
            "ignore_rooms": ["Bedroom"],
            "redaction_patterns": [{"pattern": r"\bSECRET-CODE-\d+\b", "replacement": "[REDACTED_CODE]"}],
        },
        state_dir=vault.state_dir,
        from_cli=False,
    )
    save_policy({"locked": True}, state_dir=vault.state_dir, from_cli=True)
    assert load_policy(vault.state_dir)["locked"] is True

    with pytest.raises(PolicyLockedError):
        save_policy({"locked": False}, state_dir=vault.state_dir, from_cli=False)
    with pytest.raises(PolicyLockedError):
        save_policy({"ignore_rooms": []}, state_dir=vault.state_dir, from_cli=False)

    with pytest.raises(PolicyViolationError):
        connect_camera(vault, name="Private Cam", source_type="simulated_home", room="Bedroom")

    pol = load_policy(vault.state_dir)
    redacted = redact_text("rtsp://admin:hunter2@192.168.1.50/live SECRET-CODE-991", pol)
    assert "hunter2" not in redacted
    assert "SECRET-CODE-991" not in redacted
    assert "[REDACTED_CODE]" in redacted
