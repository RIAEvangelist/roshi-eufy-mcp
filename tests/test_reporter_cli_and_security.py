"""Isolated tests for forensic report writer, CLI parity, doctor, and hardened Studio HTTP security."""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from eufy_mcp.cli import main as cli_main
from eufy_mcp.connectors import seed_home_test_scenario
from eufy_mcp.dashboard import start_dashboard_background
from eufy_mcp.hosting import set_mcp_http_enabled
from eufy_mcp.policy import PolicyViolationError
from eufy_mcp.reporter import export_evidence_report, verify_evidence_bundle
from eufy_mcp.server import run_doctor
from eufy_mcp.vault import EufySafeVault


def test_forensic_report_export_dry_run_confirm_and_verify_bundle(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TWIN_ROSHI_HOME", str(tmp_path / "twin_home"))
    vault = EufySafeVault(vault_dir=tmp_path / "vault", state_dir=tmp_path / "state")
    seeded = seed_home_test_scenario(vault, scenario_dir=tmp_path / "home_fixture")

    preview = export_evidence_report(
        vault,
        photos_path=seeded["photos_manifest_path"],
        persons_path=seeded["person_ids_path"],
        transcript_path=seeded["transcript_path"],
        dry_run=True,
        use_local_llm=False,
    )
    assert preview["status"] == "dry_run_preview"
    assert "REQUIRES HUMAN" in preview["notice"]

    with pytest.raises(PolicyViolationError):
        export_evidence_report(vault, dry_run=False, confirm=False, use_local_llm=False)

    exported = export_evidence_report(
        vault,
        photos_path=seeded["photos_manifest_path"],
        persons_path=seeded["person_ids_path"],
        transcript_path=seeded["transcript_path"],
        output_dir=tmp_path / "exports",
        dry_run=False,
        confirm=True,
        use_local_llm=False,
    )
    assert exported["status"] == "exported"
    assert exported["evidence_count"] == 2
    assert Path(exported["files"]["markdown"]).is_file()
    assert Path(exported["files"]["html"]).is_file()
    assert Path(exported["files"]["manifest"]).is_file()

    verified = verify_evidence_bundle(exported["bundle_dir"])
    assert verified["valid"] is True
    assert verified["checked_evidence_files"] == 2

    # Tamper report.md and verify bundle check catches it.
    Path(exported["files"]["markdown"]).write_text("TAMPERED", encoding="utf-8")
    tampered = verify_evidence_bundle(exported["bundle_dir"])
    assert tampered["valid"] is False
    assert any("report.md" in f for f in tampered["failures"])


def test_cli_and_doctor_isolated(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys) -> None:
    monkeypatch.setenv("TWIN_ROSHI_HOME", str(tmp_path / "twin_home"))
    assert cli_main(["doctor"]) == 0
    doc = json.loads(capsys.readouterr().out)
    assert doc["status"] == "healthy"
    assert doc["capabilities"]["home_test_ready"] is True

    assert cli_main(["home-test", "--dir", str(tmp_path / "cli_home")]) == 0
    ht = json.loads(capsys.readouterr().out)
    assert ht["status"] == "home_test_ready"

    assert cli_main(["verify-custody"]) == 0
    vc = json.loads(capsys.readouterr().out)
    assert vc["valid"] is True
    assert run_doctor()["vault_summary"]["events_count"] == 2


def test_dashboard_http_security_421_options_pna_csrf_and_mcp(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TWIN_ROSHI_HOME", str(tmp_path / "twin_home"))
    vault = EufySafeVault(vault_dir=tmp_path / "vault", state_dir=tmp_path / "state")
    httpd, port, _th = start_dashboard_background(port=0, vault=vault)
    try:
        base = f"http://127.0.0.1:{port}"
        with urllib.request.urlopen(f"{base}/api/v1/health", timeout=3) as resp:
            assert resp.status == 200
            assert resp.headers.get("X-Content-Type-Options") == "nosniff"
            assert resp.headers.get("X-Frame-Options") == "SAMEORIGIN"
            assert resp.headers.get("Cache-Control") == "no-store"
            assert json.loads(resp.read().decode())["service_id"] == "roshi-eufy-mcp"

        # Untrusted Host -> canonical 421 Misdirected Request
        req_host = urllib.request.Request(f"{base}/api/v1/health", headers={"Host": "evil.attacker.example"})
        with pytest.raises(urllib.error.HTTPError) as exc_421:
            urllib.request.urlopen(req_host, timeout=3)
        assert exc_421.value.code == 421

        # OPTIONS with untrusted Origin or Private-Network preflight -> 403
        for bad_hdrs in (
            {"Origin": "https://evil.example", "Access-Control-Request-Private-Network": "true"},
            {"Origin": "https://evil.example"},
            {"Origin": f"http://127.0.0.1:{port}", "Access-Control-Request-Private-Network": "true"},
        ):
            req_opt = urllib.request.Request(f"{base}/api/v1/health", method="OPTIONS", headers=bad_hdrs)
            with pytest.raises(urllib.error.HTTPError) as exc_opt:
                urllib.request.urlopen(req_opt, timeout=3)
            assert exc_opt.value.code == 403

        # Trusted loopback OPTIONS -> 204
        req_ok = urllib.request.Request(f"{base}/api/v1/health", method="OPTIONS", headers={"Origin": f"http://127.0.0.1:{port}"})
        with urllib.request.urlopen(req_ok, timeout=3) as resp_ok:
            assert resp_ok.status == 204

        # Cross-origin POST -> 403 CSRF
        req_csrf = urllib.request.Request(
            f"{base}/api/v1/verify",
            data=b"{}",
            method="POST",
            headers={"Origin": "https://evil.example", "Content-Type": "application/json"},
        )
        with pytest.raises(urllib.error.HTTPError) as exc_csrf:
            urllib.request.urlopen(req_csrf, timeout=3)
        assert exc_csrf.value.code == 403

        # /mcp disabled by default (403), then enabled via opt-in env
        set_mcp_http_enabled(False)
        req_mcp = urllib.request.Request(
            f"{base}/mcp",
            data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize"}).encode(),
            method="POST",
            headers={"Content-Type": "application/json"},
        )
        with pytest.raises(urllib.error.HTTPError) as exc_mcp:
            urllib.request.urlopen(req_mcp, timeout=3)
        assert exc_mcp.value.code == 403

        set_mcp_http_enabled(True)
        with urllib.request.urlopen(req_mcp, timeout=3) as resp_mcp:
            assert resp_mcp.status == 200
            assert json.loads(resp_mcp.read().decode())["result"]["serverInfo"]["name"] == "roshi-eufy-mcp"
    finally:
        set_mcp_http_enabled(False)
        httpd.shutdown()
        httpd.server_close()
