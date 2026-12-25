"""Hardened Roshi Studio HTTP server & live Eufy Safe Vault dashboard."""

from __future__ import annotations

import html
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from . import CANONICAL_HOSTNAME, CANONICAL_URL, SERVICE_ID, SERVICE_NAME, __version__
from .config import get_default_config_dir, get_default_vault_dir
from .connectors import seed_home_test_scenario
from .correlator import correlate_contemporaneous_evidence
from .hosting import (
    DEFAULT_PORT,
    bind_http_server_with_fallback,
    detect_lan_ipv4_addresses,
    is_loopback_request,
    is_trusted_host_header,
    is_trusted_origin_header,
    load_hosting_config,
    record_daemon_runtime,
    to_safe_hosting_dict,
)
from .lan_share import wrap_handler_with_lan_share
from .reporter import export_evidence_report, verify_evidence_bundle
from .roshi_ecosystem import register_with_server_manager
from .server import dispatch_http_mcp_jsonrpc
from .vault import EufySafeVault

_UI_HTML = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{html.escape(SERVICE_NAME)} — Studio</title>
<style>
:root{{--bg:#0a0e17;--card:#111827;--gold:#d4a843;--text:#f1f5f9;--muted:#94a3b8;--ok:#34d399;--border:#243047}}
*{{box-sizing:border-box}}body{{margin:0;background:var(--bg);color:var(--text);font-family:system-ui,-apple-system,Segoe UI,sans-serif;line-height:1.5}}
header,main{{max-width:1100px;margin:0 auto;padding:18px}}
header{{display:flex;justify-content:space-between;align-items:center;border-bottom:1px solid var(--border);flex-wrap:wrap;gap:12px}}
.badge{{background:#182235;border:1px solid var(--gold);color:#f5d57a;padding:4px 10px;border-radius:999px;font-size:.82rem}}
.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:16px;margin-top:18px}}
.card{{background:var(--card);border:1px solid var(--border);border-radius:14px;padding:16px}}
h1,h2,h3{{margin:0 0 10px}}button{{background:var(--gold);color:#0b101b;border:0;border-radius:10px;padding:9px 14px;font-weight:700;cursor:pointer}}
pre{{white-space:pre-wrap;background:#0c1220;padding:12px;border-radius:10px;border:1px solid var(--border);font-size:.85rem;overflow:auto}}
</style>
</head>
<body>
<header>
  <div><h1>{html.escape(SERVICE_NAME)}</h1><p style="margin:0;color:var(--muted)">{html.escape(CANONICAL_URL)} | AES-256-GCM Safe Vault &amp; Contemporaneous Correlator</p></div>
  <span class="badge" id="custodyBadge">Loading custody chain...</span>
</header>
<main role="main">
  <section class="grid" aria-label="Vault Metrics">
    <div class="card"><h2>Cameras</h2><p id="camCount">0</p></div>
    <div class="card"><h2>Vaulted Events</h2><p id="evCount">0</p></div>
    <div class="card"><h2>Preserved After Remote Delete</h2><p id="delCount">0</p></div>
    <div class="card"><h2>Cross-Evidence Links</h2><p id="corCount">0</p></div>
  </section>
  <section class="card" style="margin-top:18px" aria-label="Home-Testable Quick Action">
    <h2>Home-Testable Pipeline &amp; Forensic Report</h2>
    <div style="display:flex;gap:10px;flex-wrap:wrap">
      <button type="button" onclick="seedHome()">Seed Home Test Scenario</button>
      <button type="button" onclick="runCorrelate()">Correlate Evidence</button>
      <button type="button" onclick="previewReport()">Preview SHA-256 Report</button>
    </div>
    <pre id="outBox" style="margin-top:14px">Ready. Click any action or query via MCP/CLI.</pre>
  </section>
</main>
<script>
async function refresh() {{
  const r = await fetch('/api/v1/summary');
  const d = await r.json();
  document.getElementById('camCount').textContent = d.cameras_count ?? 0;
  document.getElementById('evCount').textContent = d.events_count ?? 0;
  document.getElementById('delCount').textContent = d.remotely_deleted_preserved_count ?? 0;
  document.getElementById('corCount').textContent = d.corroborations_count ?? 0;
  document.getElementById('custodyBadge').textContent = (d.custody_chain && d.custody_chain.valid) ? 'Custody Chain Valid' : 'Custody Alert';
}}
async function postJson(url, body) {{
  const r = await fetch(url, {{method:'POST', headers:{{'Content-Type':'application/json'}}, body: JSON.stringify(body || {{}})}});
  const d = await r.json();
  document.getElementById('outBox').textContent = JSON.stringify(d, null, 2);
  refresh();
}}
const seedHome = () => postJson('/api/v1/home-test', {{}});
const runCorrelate = () => postJson('/api/v1/correlate', {{}});
const previewReport = () => postJson('/api/v1/report/preview', {{}});
refresh();
</script>
</body>
</html>
"""


def _make_handler(vault: EufySafeVault) -> type[BaseHTTPRequestHandler]:
    class DashboardHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send_common_headers(self) -> None:
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "SAMEORIGIN")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Referrer-Policy", "same-origin")

        def _send_json(self, payload: dict[str, Any], *, status: int = 200) -> None:
            raw = json.dumps(payload, indent=2, default=str).encode("utf-8")
            self.send_response(status)
            self._send_common_headers()
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _send_html(self, body: str, *, status: int = 200) -> None:
            raw = body.encode("utf-8")
            self.send_response(status)
            self._send_common_headers()
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _security_ok(self, *, is_mutation: bool = False) -> bool:
            cfg = load_hosting_config(vault.state_dir)
            allow_lan = cfg.get("mode") == "intranet"
            host_hdr = self.headers.get("Host") or ""
            if not is_trusted_host_header(host_hdr, allow_lan=allow_lan):
                self._send_json({"error": "Untrusted Host header blocked (DNS rebinding guard)."}, status=421)
                return False
            pna_req = (self.headers.get("Access-Control-Request-Private-Network") or "").strip().lower()
            if pna_req == "true":
                self._send_json({"error": "Private Network Access preflight blocked."}, status=403)
                return False
            if is_mutation:
                origin = self.headers.get("Origin") or self.headers.get("Referer") or ""
                if origin and not is_trusted_origin_header(origin, host_header=host_hdr, allow_lan=allow_lan):
                    self._send_json({"error": "Cross-origin request blocked (CSRF guard)."}, status=403)
                    return False
            return True

        def _read_json_body(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length") or 0)
            if length <= 0:
                return {}
            return json.loads(self.rfile.read(min(length, 4_000_000)).decode("utf-8"))

        def do_OPTIONS(self) -> None:  # noqa: N802
            if not self._security_ok(is_mutation=True):
                return
            self.send_response(204)
            self._send_common_headers()
            self.send_header("Allow", "GET, POST, OPTIONS")
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_GET(self) -> None:  # noqa: N802
            if not self._security_ok(is_mutation=False):
                return
            path = (self.path or "/").split("?", 1)[0]
            if path in ("/", "/index.html"):
                self._send_html(_UI_HTML)
                return
            if path == "/api/v1/health":
                self._send_json(
                    {
                        "status": "ok",
                        "service_id": SERVICE_ID,
                        "service_name": SERVICE_NAME,
                        "version": __version__,
                        "canonical_url": CANONICAL_URL,
                    }
                )
                return
            if path == "/api/v1/summary":
                self._send_json(vault.get_summary())
                return
            if path == "/api/v1/cameras":
                self._send_json({"cameras": vault.list_cameras()})
                return
            if path == "/api/v1/events":
                self._send_json({"events": vault.list_events(limit=100)})
                return
            if path == "/api/v1/corroborations":
                self._send_json({"corroborations": vault.list_corroborations()})
                return
            if path == "/api/v1/reports":
                self._send_json({"reports": vault.list_report_runs()})
                return
            if path == "/api/v1/hosting":
                cfg = load_hosting_config(vault.state_dir)
                self._send_json(to_safe_hosting_dict(cfg))
                return
            self._send_json({"error": "Not found"}, status=404)

        def do_POST(self) -> None:  # noqa: N802
            if not self._security_ok(is_mutation=True):
                return
            path = (self.path or "/").split("?", 1)[0]
            if path == "/mcp":
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(min(length, 4_000_000)) if length > 0 else b"{}"
                is_lb = is_loopback_request(self.client_address[0], self.headers)
                code, resp = dispatch_http_mcp_jsonrpc(raw, headers=self.headers, state_dir=vault.state_dir, is_loopback=is_lb)
                self._send_json(resp, status=code)
                return
            try:
                body = self._read_json_body()
            except Exception as exc:
                self._send_json({"error": f"Invalid JSON body: {exc}"}, status=400)
                return
            if path == "/api/v1/home-test":
                self._send_json(seed_home_test_scenario(vault, scenario_dir=body.get("scenario_dir")))
                return
            if path == "/api/v1/correlate":
                self._send_json(
                    correlate_contemporaneous_evidence(
                        vault,
                        camera_id=body.get("camera_id"),
                        photos_path=body.get("photos_path"),
                        persons_path=body.get("persons_path"),
                        transcript_path=body.get("transcript_path"),
                        window_seconds=float(body.get("window_seconds") or 300.0),
                    )
                )
                return
            if path == "/api/v1/report/preview":
                self._send_json(export_evidence_report(vault, dry_run=True))
                return
            if path == "/api/v1/verify":
                bundle_dir = body.get("bundle_dir")
                self._send_json(
                    {"custody_chain": vault.verify_custody_chain(), "bundle": verify_evidence_bundle(bundle_dir) if bundle_dir else None}
                )
                return
            self._send_json({"error": "Not found"}, status=404)

    return DashboardHandler


def start_dashboard_background(
    *,
    port: int | None = None,
    vault: EufySafeVault | None = None,
) -> tuple[ThreadingHTTPServer, int, threading.Thread]:
    v = vault or EufySafeVault(vault_dir=get_default_vault_dir(), state_dir=get_default_config_dir())
    cfg = load_hosting_config(v.state_dir)
    bind_host = str(cfg.get("bind_host") or "127.0.0.1")
    target_port = int(DEFAULT_PORT if port is None else port)
    base_handler = _make_handler(v)
    lan_ips = detect_lan_ipv4_addresses()
    def _lan_state(_handler: Any) -> dict[str, Any]:
        c = load_hosting_config(v.state_dir)
        return {
            "intranet_enabled": c.get("mode") == "intranet",
            "require_auth": bool(c.get("require_auth", True)),
            "bearer_token": str(c.get("token") or ""),
            "port": int(c.get("port") or DEFAULT_PORT),
            "lan_ips": lan_ips,
        }

    wrapped_handler = wrap_handler_with_lan_share(
        base_handler,
        service_name=SERVICE_NAME,
        local_hostname=CANONICAL_HOSTNAME,
        get_state_fn=_lan_state,
    )
    httpd, bound_port = bind_http_server_with_fallback(bind_host, target_port, wrapped_handler, ThreadingHTTPServer)
    th = threading.Thread(target=httpd.serve_forever, daemon=True)
    th.start()
    return httpd, bound_port, th


def ensure_dashboard_running(*, state_dir: Path | None = None) -> dict[str, Any]:
    v = EufySafeVault(vault_dir=get_default_vault_dir(), state_dir=state_dir or get_default_config_dir())
    cfg = load_hosting_config(v.state_dir)
    _httpd, port, _th = start_dashboard_background(port=int(cfg.get("port") or DEFAULT_PORT), vault=v)
    record_daemon_runtime(port, state_dir=v.state_dir)
    register_with_server_manager(port=port, exposure_policy=str(cfg.get("mode") or "local_only"), auto_start=False)
    return {"status": "started", **to_safe_hosting_dict(cfg, live_port=port)}


def serve_forever(*, state_dir: Path | None = None) -> int:
    v = EufySafeVault(vault_dir=get_default_vault_dir(), state_dir=state_dir or get_default_config_dir())
    cfg = load_hosting_config(v.state_dir)
    httpd, port, _th = start_dashboard_background(port=int(cfg.get("port") or DEFAULT_PORT), vault=v)
    record_daemon_runtime(port, state_dir=v.state_dir)
    register_with_server_manager(port=port, exposure_policy=str(cfg.get("mode") or "local_only"), auto_start=False)
    try:
        while True:
            time.sleep(1.0)
    except KeyboardInterrupt:
        httpd.shutdown()
        httpd.server_close()
    return 0
