"""Native chromeless desktop app launcher, PWA manifest/SW, and local app installer for Roshi's Eufy MCP."""

from __future__ import annotations

import datetime as dt
import json
import subprocess
from pathlib import Path
from typing import Any

from . import CANONICAL_HOSTNAME, CANONICAL_URL, DEFAULT_DASHBOARD_PORT
from .config import ensure_private_dir, get_default_config_dir
from .roshi_ecosystem import ensure_canonical_hostname_viable, ensure_service_started_via_server_manager
from .setup_window import find_app_mode_browser

APP_NAME = "Roshi's Eufy & Camera Evidence Safe Vault Studio"
APP_SHORT_NAME = "Eufy Safe Vault"
APP_DESCRIPTION = (
    "100% Local Home-Testable Eufy & Camera Safe Vault with contemporaneous photo, person-ID & transcript "
    "reasoning and SHA-256 chain of custody."
)

SERVICE_WORKER_JS = """/* Roshi's Eufy & Camera Evidence MCP — Local PWA Service Worker */
self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', (event) => event.waitUntil(self.clients.claim()));
self.addEventListener('fetch', (event) => {
  if (event.request.method !== 'GET') return;
  event.respondWith(fetch(event.request));
});
"""


def build_web_manifest() -> dict[str, Any]:
    return {
        "name": APP_NAME,
        "short_name": APP_SHORT_NAME,
        "description": APP_DESCRIPTION,
        "start_url": "/",
        "scope": "/",
        "display": "standalone",
        "background_color": "#090d16",
        "theme_color": "#090d16",
        "icons": [
            {"src": "/assets/logo.png", "sizes": "512x512", "type": "image/png", "purpose": "any maskable"},
        ],
    }


def _install_state_path(state_dir: Path | None = None) -> Path:
    return ensure_private_dir(Path(state_dir or get_default_config_dir())) / "app_install.json"


def get_app_install_status(state_dir: Path | None = None) -> dict[str, Any]:
    p = _install_state_path(state_dir)
    if p.is_file():
        try:
            raw = json.loads(p.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                return raw
        except Exception:
            pass
    return {"installed": False, "dismissed": False, "canonical_url": CANONICAL_URL}


def mark_app_install_state(
    *,
    installed: bool | None = None,
    dismissed: bool | None = None,
    state_dir: Path | None = None,
) -> dict[str, Any]:
    cur = get_app_install_status(state_dir)
    if installed is not None:
        cur["installed"] = bool(installed)
    if dismissed is not None:
        cur["dismissed"] = bool(dismissed)
    cur["canonical_url"] = CANONICAL_URL
    cur["updated_at"] = dt.datetime.now(dt.timezone.utc).isoformat()
    _install_state_path(state_dir).write_text(json.dumps(cur, indent=2) + "\n", encoding="utf-8")
    return cur


def launch_chromeless_dashboard(url: str = CANONICAL_URL, *, port: int = DEFAULT_DASHBOARD_PORT) -> dict[str, Any]:
    ensure_service_started_via_server_manager(port=port)
    viability = ensure_canonical_hostname_viable(hostname=CANONICAL_HOSTNAME, port=port)
    exe, _browser_name = find_app_mode_browser()
    target = url or CANONICAL_URL
    if exe:
        subprocess.Popen([exe, f"--app={target}", "--window-size=1280,880"])
        return {"status": "opened", "canonical_url": target, "browser": exe, "viability": viability}
    return {"status": "no_app_browser", "canonical_url": target, "viability": viability}
