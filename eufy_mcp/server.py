"""FastMCP server & Streamable HTTP JSON-RPC dispatcher for Roshi's Eufy & Camera Evidence MCP."""

from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path
from typing import Any

try:
    from mcp.server.mcpserver import MCPServer
except ImportError:  # pragma: no cover
    from mcp.server.fastmcp import FastMCP as MCPServer

from mcp.types import ToolAnnotations

from . import CANONICAL_URL, SERVICE_ID, SERVICE_NAME, __version__
from .config import get_default_config_dir, get_default_export_dir, get_default_vault_dir
from .connectors import (
    capture_rtsp_snapshot,
    connect_camera,
    import_google_cameras_sibling_vault,
    open_eufy_web_login,
    seed_home_test_scenario,
    sync_eufy_web_bridge,
    sync_local_archive_camera,
)
from .correlator import correlate_contemporaneous_evidence as run_correlator
from .desktop_app import launch_chromeless_dashboard
from .hosting import is_mcp_http_enabled, manage_hosting_action, verify_bearer_token, load_hosting_config
from .policy import load_policy, save_policy
from .reporter import export_evidence_report as write_report_bundle
from .reporter import verify_evidence_bundle
from .roshi_ecosystem import (
    discover_running_local_llm_endpoint,
    discover_sibling_vault_roots,
    ensure_canonical_hostname_viable,
)
from .vault import EufySafeVault
from .watcher import EufyWatchEngine

mcp = MCPServer(SERVICE_NAME)


def _vault() -> EufySafeVault:
    return EufySafeVault(vault_dir=get_default_vault_dir(), state_dir=get_default_config_dir())


def _j(payload: dict[str, Any]) -> str:
    return json.dumps(payload, indent=2, default=str)


def run_doctor(*, vault: EufySafeVault | None = None) -> dict[str, Any]:
    v = vault or _vault()
    summary = v.get_summary()
    hosting = manage_hosting_action("status", state_dir=v.state_dir)
    pol = load_policy(v.state_dir)
    llm = discover_running_local_llm_endpoint()
    siblings = discover_sibling_vault_roots()
    return {
        "status": "healthy" if summary["custody_chain"]["valid"] else "custody_warning",
        "service_id": SERVICE_ID,
        "service_name": SERVICE_NAME,
        "version": __version__,
        "canonical_url": CANONICAL_URL,
        "vault_summary": summary,
        "hosting": hosting,
        "policy": {
            "locked": bool(pol.get("locked")),
            "strict_non_destructive_vault": True,
            "ignore_cameras_count": len(pol.get("ignore_cameras") or []),
            "ignore_rooms_count": len(pol.get("ignore_rooms") or []),
        },
        "capabilities": {
            "ffmpeg_rtsp": bool(shutil.which("ffmpeg")),
            "local_llm_active": bool(llm),
            "local_llm_model": llm.get("model") if llm else None,
            "home_test_ready": True,
        },
        "sibling_vaults": siblings,
    }


@mcp.tool(
    title="Eufy Safe Vault Doctor",
    description="Inspect vault crypto health, SHA-256 custody chain, hosting mode, privacy policy, ffmpeg RTSP readiness, and sibling Roshi vaults.",
    annotations=ToolAnnotations(title="Eufy Safe Vault Doctor", read_only_hint=True, open_world_hint=False),
)
def eufy_doctor() -> str:
    return _j(run_doctor())


@mcp.tool(
    title="Manage Hosting",
    description="Inspect or control Eufy Studio hosting (action='status'|'start'|'stop'|'enable_intranet'|'disable_intranet'|'rotate_token').",
    annotations=ToolAnnotations(title="Manage Hosting", read_only_hint=False, open_world_hint=False),
)
def manage_hosting(action: str = "status", require_auth: bool = True) -> str:
    return _j(manage_hosting_action(action, require_auth=require_auth, state_dir=get_default_config_dir()))


@mcp.tool(
    title="Open Eufy Studio Dashboard",
    description="Start the local Eufy Studio daemon if needed, verify https://roshi.eufy.local/, and launch the desktop dashboard.",
    annotations=ToolAnnotations(title="Open Eufy Studio Dashboard", read_only_hint=False, open_world_hint=False),
)
def open_dashboard(open_browser: bool = True) -> str:
    host_info = manage_hosting_action("start", state_dir=get_default_config_dir())
    dns_info = ensure_canonical_hostname_viable(port=int(host_info.get("port") or 8828))
    launch_res = launch_chromeless_dashboard(CANONICAL_URL) if open_browser else {"status": "url_ready", "url": CANONICAL_URL}
    return _j({"hosting": host_info, "canonical": dns_info, "window": launch_res})


@mcp.tool(
    title="Seed Home-Testable Eufy Scenario",
    description="Create a realistic self-contained home test scenario (2 simulated Eufy cameras, encrypted vault captures, matching handheld photo, person ID, and transcript).",
    annotations=ToolAnnotations(title="Seed Home-Testable Eufy Scenario", read_only_hint=False, open_world_hint=False),
)
def seed_home_test(scenario_dir: str | None = None) -> str:
    return _j(seed_home_test_scenario(_vault(), scenario_dir=scenario_dir))


@mcp.tool(
    title="Connect Eufy or Companion Camera",
    description="Register a camera source (`simulated_home`, `local_archive`, `rtsp`, `eufy_web`, `google_cameras`) in the encrypted Safe Vault.",
    annotations=ToolAnnotations(title="Connect Eufy Camera", read_only_hint=False, open_world_hint=False),
)
def connect_eufy_camera(
    name: str,
    source_type: str = "simulated_home",
    camera_id: str | None = None,
    serial: str = "",
    room: str = "",
    stream_url: str = "",
    watch_dir: str | None = None,
) -> str:
    return _j(
        connect_camera(
            _vault(),
            name=name,
            source_type=source_type,
            camera_id=camera_id,
            serial=serial,
            room=room,
            stream_url=stream_url,
            watch_dir=watch_dir,
        )
    )


@mcp.tool(
    title="List Registered Cameras",
    description="List registered Eufy & integrated camera sources (filtered by privacy ignore policy, RTSP passwords masked).",
    annotations=ToolAnnotations(title="List Registered Cameras", read_only_hint=True, open_world_hint=False),
)
def list_cameras() -> str:
    v = _vault()
    return _j({"cameras": v.list_cameras(), "web_bridge": sync_eufy_web_bridge()})


@mcp.tool(
    title="Open Eufy Web Login",
    description="Open user-controlled https://mysecurity.eufylife.com/ login window (never stores passwords or bypasses 2FA).",
    annotations=ToolAnnotations(title="Open Eufy Web Login", read_only_hint=False, open_world_hint=False),
)
def open_eufy_login() -> str:
    return _j(open_eufy_web_login())


@mcp.tool(
    title="Sync Camera Events & Reconcile Deletions",
    description="Ingest camera clips/snapshots from local_archive/simulated_home into AES-256-GCM vault and non-destructively flag remote deletions.",
    annotations=ToolAnnotations(title="Sync Camera Events", read_only_hint=False, open_world_hint=False),
)
def sync_camera_events(
    camera_id: str,
    archive_dir: str | None = None,
    reconcile_missing: bool = True,
) -> str:
    v = _vault()
    cam = v.get_camera(camera_id)
    if not cam:
        raise LookupError(f"Camera {camera_id!r} not found.")
    target = archive_dir or cam.get("watch_dir")
    if not target:
        return _j({"status": "no_archive_dir", "camera_id": camera_id, "bridge": sync_eufy_web_bridge()})
    return _j(sync_local_archive_camera(v, camera_id=camera_id, archive_dir=target, reconcile_missing=reconcile_missing))


@mcp.tool(
    title="Capture Live RTSP Snapshot",
    description="Capture one frame from a local RTSP Eufy HomeBase/Indoor Cam stream via ffmpeg (`dry_run=True` preview by default).",
    annotations=ToolAnnotations(title="Capture RTSP Snapshot", read_only_hint=False, open_world_hint=False),
)
def rtsp_snapshot(camera_id: str, dry_run: bool = True) -> str:
    return _j(capture_rtsp_snapshot(_vault(), camera_id=camera_id, dry_run=dry_run))


@mcp.tool(
    title="Import Google Cameras Sibling Vault",
    description="Import non-ignored camera snapshots read-only from sibling roshi-google-cameras-mcp into unified custody timeline.",
    annotations=ToolAnnotations(title="Import Google Cameras Vault", read_only_hint=False, open_world_hint=False),
)
def import_google_cameras_vault(sibling_vault_dir: str | None = None, limit: int = 50) -> str:
    return _j(import_google_cameras_sibling_vault(_vault(), sibling_vault_dir=sibling_vault_dir, limit=limit))


@mcp.tool(
    title="Search Safe Vault Events",
    description="Full-text search across vaulted Eufy camera events, person labels, scenes, and remotely deleted items preserved in custody.",
    annotations=ToolAnnotations(title="Search Safe Vault Events", read_only_hint=True, open_world_hint=False),
)
def search_vault_events(
    query: str | None = None,
    camera_id: str | None = None,
    remote_status: str | None = None,
    limit: int = 50,
) -> str:
    return _j({"events": _vault().list_events(query=query, camera_id=camera_id, remote_status=remote_status, limit=limit)})


@mcp.tool(
    title="Correlate Contemporaneous Photos, Person IDs & Transcripts",
    description="Link Eufy camera events with contemporaneous photos, person IDs, and transcripts inside `window_seconds`, applying privacy redaction before local Model Manager AI reasoning.",
    annotations=ToolAnnotations(title="Correlate Contemporaneous Evidence", read_only_hint=False, open_world_hint=False),
)
def correlate_evidence(
    camera_id: str | None = None,
    photos_path: str | None = None,
    persons_path: str | None = None,
    transcript_path: str | None = None,
    window_seconds: float = 300.0,
    persist_links: bool = True,
    use_local_llm: bool = True,
) -> str:
    return _j(
        run_correlator(
            _vault(),
            camera_id=camera_id,
            photos_path=photos_path,
            persons_path=persons_path,
            transcript_path=transcript_path,
            window_seconds=window_seconds,
            persist_links=persist_links,
            use_local_llm=use_local_llm,
        )
    )


@mcp.tool(
    title="Export Forensic Evidence Report",
    description="Generate verifiable MD/HTML/PDF + SHA-256 manifest report uniting Eufy events, photos, person IDs & transcripts (`dry_run=True` default; requires `confirm=True` when `dry_run=False`).",
    annotations=ToolAnnotations(title="Export Forensic Evidence Report", read_only_hint=False, open_world_hint=False),
)
def export_evidence_report(
    title: str = "Eufy Camera & Contemporaneous Evidence Report",
    camera_id: str | None = None,
    photos_path: str | None = None,
    persons_path: str | None = None,
    transcript_path: str | None = None,
    window_seconds: float = 300.0,
    output_dir: str | None = None,
    include_pdf: bool = False,
    dry_run: bool = True,
    confirm: bool = False,
    use_local_llm: bool = True,
) -> str:
    return _j(
        write_report_bundle(
            _vault(),
            title=title,
            camera_id=camera_id,
            photos_path=photos_path,
            persons_path=persons_path,
            transcript_path=transcript_path,
            window_seconds=window_seconds,
            output_dir=output_dir or str(get_default_export_dir()),
            include_pdf=include_pdf,
            dry_run=dry_run,
            confirm=confirm,
            use_local_llm=use_local_llm,
        )
    )


@mcp.tool(
    title="Verify Custody Chain or Exported Bundle",
    description="Audit the SHA-256 linked `custody_events` ledger or verify every artifact SHA-256 inside an exported report bundle.",
    annotations=ToolAnnotations(title="Verify Custody Chain & Bundle", read_only_hint=True, open_world_hint=False),
)
def verify_custody_and_bundle(bundle_dir: str | None = None) -> str:
    chain = _vault().verify_custody_chain()
    bundle = verify_evidence_bundle(bundle_dir) if bundle_dir else None
    return _j({"custody_chain": chain, "bundle": bundle})


@mcp.tool(
    title="Manage Privacy Policy & Watch Engine",
    description="Inspect or update privacy ignore/redaction rules (`action='get'|'update'|'watch_status'|'watch_poll'`). Locked policies can only be unlocked via local CLI.",
    annotations=ToolAnnotations(title="Manage Privacy Policy & Watcher", read_only_hint=False, open_world_hint=False),
)
def manage_privacy_and_watch(
    action: str = "get",
    updates: dict[str, Any] | None = None,
) -> str:
    act = (action or "get").strip().lower()
    v = _vault()
    if act == "get":
        return _j({"policy": load_policy(v.state_dir)})
    if act == "update":
        return _j({"policy": save_policy(updates or {}, state_dir=v.state_dir, from_cli=False)})
    if act == "watch_status":
        return _j(EufyWatchEngine(v).get_status())
    if act == "watch_poll":
        return _j(EufyWatchEngine(v).poll_once())
    raise ValueError("action must be one of: get, update, watch_status, watch_poll")


def dispatch_http_mcp_jsonrpc(
    body_bytes: bytes,
    *,
    headers: Any = None,
    state_dir: Path | None = None,
    is_loopback: bool = True,
) -> tuple[int, dict[str, Any]]:
    """Opt-in Streamable HTTP `/mcp` JSON-RPC dispatcher (disabled 403 by default)."""
    if not is_mcp_http_enabled():
        return 403, {"error": "Streamable HTTP /mcp is disabled by default; set ROSHI_EUFY_MCP_HTTP=1 to enable."}
    cfg = load_hosting_config(state_dir)
    if not is_loopback or (cfg.get("mode") == "intranet" and cfg.get("require_auth", True)):
        auth = ""
        if headers and hasattr(headers, "get"):
            auth = str(headers.get("Authorization") or "")
        tok = auth[7:].strip() if auth.lower().startswith("bearer ") else ""
        if not verify_bearer_token(cfg, tok):
            return 401, {"error": "Bearer token required for HTTP /mcp access."}
    try:
        req = json.loads(body_bytes.decode("utf-8"))
    except Exception:
        return 400, {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}
    req_id = req.get("id")
    method = str(req.get("method") or "")
    if method == "initialize":
        return 200, {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2025-03-26",
                "serverInfo": {"name": SERVICE_ID, "version": __version__},
                "capabilities": {"tools": {}},
            },
        }
    if method == "tools/list":
        return 200, {"jsonrpc": "2.0", "id": req_id, "result": {"tools": [{"name": "eufy_doctor"}, {"name": "correlate_evidence"}]}}
    if method == "tools/call":
        name = str((req.get("params") or {}).get("name") or "")
        if name == "eufy_doctor":
            return 200, {"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": eufy_doctor()}]}}
        return 404, {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Unknown tool: {name}"}}
    return 400, {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Unsupported method: {method}"}}


def main() -> int:
    mcp.run()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
