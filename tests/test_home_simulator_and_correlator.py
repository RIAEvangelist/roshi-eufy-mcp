"""Isolated tests for home-testable simulator, remote-deletion survival, sibling cameras, and AI correlator."""

from __future__ import annotations

import json
import sqlite3
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from eufy_mcp.connectors import (
    _make_sample_jpeg,
    import_google_cameras_sibling_vault,
    seed_home_test_scenario,
)
from eufy_mcp.correlator import correlate_contemporaneous_evidence
from eufy_mcp.policy import save_policy
from eufy_mcp.vault import EufySafeVault
from eufy_mcp.watcher import EufyWatchEngine


def test_home_scenario_survives_remote_deletion_and_correlates(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("TWIN_ROSHI_HOME", str(tmp_path / "twin_home"))
    vault = EufySafeVault(vault_dir=tmp_path / "vault", state_dir=tmp_path / "state")
    seeded = seed_home_test_scenario(vault, scenario_dir=tmp_path / "home_fixture")
    assert seeded["status"] == "home_test_ready"
    assert len(seeded["vaulted_events"]) == 2

    # Simulate Eufy / source clip deletion of the first clip and verify Safe Vault retains & flags it.
    first_src = Path(seeded["scenario_dir"]) / "eufy_archive" / "front_door_motion_001.jpg"
    first_sha = seeded["vaulted_events"][0]["sha256_original"]
    first_id = seeded["vaulted_events"][0]["event_id"]
    first_src.unlink()

    poll_res = EufyWatchEngine(vault).poll_once(notify=False)
    assert poll_res["newly_deleted_remotely_count"] == 1
    preserved = vault.list_events(remote_status="deleted_remotely")
    assert len(preserved) == 1
    assert preserved[0]["event_id"] == first_id
    assert preserved[0]["vault_retained"] is True
    assert len(vault.read_decrypted_bytes(first_id)) > 100
    assert vault.get_event(first_id)["sha256_original"] == first_sha

    # Offline correlator (no local LLM running) succeeds deterministically with all 3 corroboration modalities.
    corr = correlate_contemporaneous_evidence(
        vault,
        photos_path=seeded["photos_manifest_path"],
        persons_path=seeded["person_ids_path"],
        transcript_path=seeded["transcript_path"],
        window_seconds=300.0,
        use_local_llm=False,
    )
    assert corr["event_count"] == 2
    assert corr["total_corroborations"] >= 6
    assert corr["reasoning"]["mode"] == "deterministic_only"
    kinds = {c["kind"] for e in corr["timeline"] for c in e["corroborations"]}
    assert kinds == {"photo", "person_id", "transcript"}


def test_correlator_redacts_pii_before_mocked_local_llm_call(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("TWIN_ROSHI_HOME", str(tmp_path / "twin_home"))
    vault = EufySafeVault(vault_dir=tmp_path / "vault", state_dir=tmp_path / "state")
    save_policy({"redaction_patterns": [{"pattern": "999-SECRET-SSN", "replacement": "[REDACTED_SSN]"}]}, state_dir=vault.state_dir, from_cli=True)
    seeded = seed_home_test_scenario(vault, scenario_dir=tmp_path / "home_fixture")

    # Inject sensitive string into transcript turns before correlating.
    tx_path = Path(seeded["transcript_path"])
    tx_doc = json.loads(tx_path.read_text(encoding="utf-8"))
    tx_doc["turns"][0]["text"] = "Please verify SSN 999-SECRET-SSN at front porch."
    tx_path.write_text(json.dumps(tx_doc), encoding="utf-8")

    captured_prompts: list[str] = []

    class MockLLM(BaseHTTPRequestHandler):
        def log_message(self, *args):
            return

        def do_POST(self):
            n = int(self.headers.get("Content-Length") or 0)
            captured_prompts.append(self.rfile.read(n).decode("utf-8"))
            out = json.dumps({"choices": [{"message": {"content": "Verified visitor timeline with [REDACTED_SSN]."}}]}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)

    srv = HTTPServer(("127.0.0.1", 0), MockLLM)
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        res = correlate_contemporaneous_evidence(
            vault,
            photos_path=seeded["photos_manifest_path"],
            persons_path=seeded["person_ids_path"],
            transcript_path=tx_path,
            use_local_llm=True,
            llm_info={"endpoint": f"http://127.0.0.1:{srv.server_address[1]}/v1", "model": "mock-qwen-local"},
        )
    finally:
        srv.shutdown()
        srv.server_close()

    assert res["reasoning"]["mode"] == "local_llm"
    assert captured_prompts
    assert "999-SECRET-SSN" not in captured_prompts[0]
    assert "[REDACTED_SSN]" in captured_prompts[0]


def test_import_google_cameras_sibling_vault_readonly(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("TWIN_ROSHI_HOME", str(tmp_path / "twin_home"))
    sib_dir = tmp_path / "google_cam_vault"
    sib_dir.mkdir(parents=True)
    snap = sib_dir / "nest_front_01.jpg"
    snap.write_bytes(_make_sample_jpeg("NEST FRONT SNAP"))

    db = sqlite3.connect(str(sib_dir / "vault.db"))
    db.execute("CREATE TABLE snapshots (id INTEGER PRIMARY KEY, camera_name TEXT, file_path TEXT, captured_at TEXT, vlm_summary TEXT)")
    db.execute(
        "INSERT INTO snapshots VALUES (?, ?, ?, ?, ?)",
        (1, "Nest Doorbell", str(snap), "2026-12-25T18:01:00+00:00", "Package placed near mat."),
    )
    db.commit()
    db.close()

    vault = EufySafeVault(vault_dir=tmp_path / "vault", state_dir=tmp_path / "state")
    res = import_google_cameras_sibling_vault(vault, sibling_vault_dir=sib_dir)
    assert res["status"] == "ok"
    assert res["imported_count"] == 1
    assert len(vault.list_events(query="Package")) == 1
