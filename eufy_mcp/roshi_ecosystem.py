"""Zero-dependency Roshi / TWiN ecosystem discovery & Model Manager delegation for Roshi's Eufy MCP."""

from __future__ import annotations

import json
import os
import socket
import ssl
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from . import CANONICAL_HOSTNAME, CANONICAL_URL, DEFAULT_DASHBOARD_PORT, SERVICE_ID, SERVICE_NAME
from .config import get_twin_roshi_root

SERVER_MANAGER_URL = os.environ.get("ROSHI_SERVER_MANAGER_URL", "https://roshi.servers.local").rstrip("/")
MODEL_MANAGER_URL = os.environ.get("ROSHI_MODEL_MANAGER_URL", "https://roshi.models.local").rstrip("/")
SPEECH_DAEMON_URL = os.environ.get("ROSHI_SPEECH_DAEMON_URL", "https://roshi.speech.local").rstrip("/")
AGENT_BOARD_URL = os.environ.get("ROSHI_AGENT_BOARD_URL", "https://roshi.board.local").rstrip("/")
ENVIRONMENT_URL = os.environ.get("ROSHI_ENVIRONMENT_URL", "https://roshi.env.local").rstrip("/")

ROSHI_LOCAL_CA_PATH = Path.home() / ".roshi-server-manager-mcp" / "certs" / "roshi-local-ca.crt"

_INTERNAL_FALLBACK_PORTS: dict[str, int] = {
    "roshi.servers.local": 8790,
    "roshi.models.local": 8780,
    "roshi.board.local": 8785,
    "roshi.speech.local": 8765,
    "roshi.env.local": 8795,
    CANONICAL_HOSTNAME: DEFAULT_DASHBOARD_PORT,
}

_LOCAL_OPENER_CACHE: tuple[float | None, urllib.request.OpenerDirector] | None = None


def _build_local_ssl_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    if ROSHI_LOCAL_CA_PATH.exists():
        try:
            ctx.load_verify_locations(cafile=str(ROSHI_LOCAL_CA_PATH))
        except Exception:
            pass
    return ctx


def get_local_opener() -> urllib.request.OpenerDirector:
    global _LOCAL_OPENER_CACHE
    try:
        mtime: float | None = ROSHI_LOCAL_CA_PATH.stat().st_mtime if ROSHI_LOCAL_CA_PATH.exists() else None
    except OSError:
        mtime = None
    if _LOCAL_OPENER_CACHE is None or _LOCAL_OPENER_CACHE[0] != mtime:
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            urllib.request.HTTPSHandler(context=_build_local_ssl_context()),
        )
        _LOCAL_OPENER_CACHE = (mtime, opener)
    return _LOCAL_OPENER_CACHE[1]


def _fallback_loopback_url(url: str) -> str | None:
    parsed = urllib.parse.urlparse(url)
    host = (parsed.hostname or "").lower()
    if parsed.scheme != "https" or host not in _INTERNAL_FALLBACK_PORTS:
        return None
    port = _INTERNAL_FALLBACK_PORTS[host]
    path = parsed.path or ""
    query = f"?{parsed.query}" if parsed.query else ""
    return f"http://127.0.0.1:{port}{path}{query}"


def _http_json(
    method: str,
    url: str,
    payload: dict[str, Any] | None = None,
    timeout: float = 0.8,
) -> dict[str, Any] | None:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Content-Type": "application/json"} if data is not None else {}
    opener = get_local_opener()
    urls = [url]
    fallback = _fallback_loopback_url(url)
    if fallback:
        urls.append(fallback)
    for target in urls:
        req = urllib.request.Request(target, data=data, headers=headers, method=method)
        try:
            with opener.open(req, timeout=timeout) as resp:
                if 200 <= resp.status < 300:
                    return json.loads(resp.read().decode("utf-8"))
        except Exception:
            continue
    return None


def _ecosystem_notifications_suppressed() -> bool:
    if os.environ.get("ROSHI_EUFY_ALLOW_TEST_EVENTS") == "1":
        return False
    if os.environ.get("ROSHI_EUFY_DISABLE_ECOSYSTEM") == "1":
        return True
    return bool(os.environ.get("PYTEST_CURRENT_TEST"))


def register_with_server_manager(
    *,
    port: int = DEFAULT_DASHBOARD_PORT,
    exposure_policy: str = "local_only",
    auto_start: bool = False,
) -> dict[str, Any] | None:
    payload = {
        "id": SERVICE_ID,
        "name": SERVICE_NAME,
        "description": "Home-testable Eufy & multi-camera encrypted Safe Vault, cross-evidence correlator & report writer.",
        "hostname": CANONICAL_HOSTNAME,
        "url": CANONICAL_URL,
        "port": int(port),
        "health_url": f"http://127.0.0.1:{int(port)}/api/v1/health",
        "exposure_policy": exposure_policy,
        "managed": True,
        "auto_start": bool(auto_start),
        "auto_restart": False,
        "allow_port_conflict": True,
        "command": ["python", "-m", "eufy_mcp.cli", "hosting", "serve"],
    }
    return _http_json("POST", f"{SERVER_MANAGER_URL}/api/v1/servers", payload=payload, timeout=0.9)


def ensure_service_started_via_server_manager(*, port: int = DEFAULT_DASHBOARD_PORT) -> dict[str, Any] | None:
    register_with_server_manager(port=port, auto_start=False)
    return _http_json("POST", f"{SERVER_MANAGER_URL}/api/v1/servers/{SERVICE_ID}/start", timeout=1.0)


def ensure_canonical_hostname_viable(*, hostname: str = CANONICAL_HOSTNAME, port: int = DEFAULT_DASHBOARD_PORT) -> dict[str, Any]:
    resolved_ip = ""
    dns_ok = False
    try:
        resolved_ip = socket.gethostbyname(hostname)
        dns_ok = bool(resolved_ip)
    except OSError:
        dns_ok = False
    cert_sync = None
    if not dns_ok:
        cert_sync = _http_json("POST", f"{SERVER_MANAGER_URL}/api/v1/certs/sync", payload={"hostnames": [hostname]}, timeout=1.0)
        try:
            resolved_ip = socket.gethostbyname(hostname)
            dns_ok = bool(resolved_ip)
        except OSError:
            pass
    return {
        "hostname": hostname,
        "canonical_url": f"https://{hostname}/",
        "port": int(port),
        "viable": dns_ok,
        "dns_resolved": dns_ok,
        "resolved_ip": resolved_ip,
        "cert_sync_attempted": cert_sync is not None,
    }


def _discover_running_endpoint(want_vision: bool = False) -> dict[str, str] | None:
    """Query Roshi Model Manager / Environment for an active local OpenAI-compatible LLM/VLM."""
    for base_url, path in (
        (MODEL_MANAGER_URL, "/api/v1/running"),
        (ENVIRONMENT_URL, "/api/v1/models/status"),
    ):
        data = _http_json("GET", f"{base_url}{path}", timeout=0.8)
        if not isinstance(data, dict):
            continue
        items = data.get("instances") or data.get("running") or data.get("models") or []
        if not isinstance(items, list):
            continue
        for inst in items:
            if not isinstance(inst, dict):
                continue
            status = str(inst.get("status") or "running").lower()
            if status not in ("running", "ready", "loaded", "healthy"):
                continue
            ep = str(inst.get("endpoint") or inst.get("api_base") or inst.get("base_url") or "").strip().rstrip("/")
            model = str(inst.get("model") or inst.get("model_id") or inst.get("id") or "").strip()
            task = str(inst.get("task") or inst.get("modality") or inst.get("kind") or "").lower()
            if not (ep and model):
                continue
            if want_vision and task and not any(k in task for k in ("vlm", "vision", "multimodal", "llm", "chat")):
                continue
            if not want_vision and task and task in ("asr", "tts", "embedding", "reranker"):
                continue
            return {"endpoint": ep, "model": model, "task": task or ("vlm" if want_vision else "llm")}
    return None


def discover_running_local_llm_endpoint() -> dict[str, str] | None:
    return _discover_running_endpoint(want_vision=False)


def discover_running_local_vlm_endpoint() -> dict[str, str] | None:
    return _discover_running_endpoint(want_vision=True)


def discover_sibling_vault_roots() -> dict[str, dict[str, Any]]:
    """Inspect whether companion Roshi evidence vaults exist locally (read-only status only)."""
    root = get_twin_roshi_root()
    siblings = {
        "google_cameras": root / "google-cameras" / "vault",
        "google_photos": root / "google-photos" / "vault",
        "transcription": Path.home() / "RoshiTranscripts",
        "ftr": root / "ftr",
        "recorder": Path.home() / "RoshiRecordings",
    }
    out: dict[str, dict[str, Any]] = {}
    for k, p in siblings.items():
        out[k] = {"path": str(p), "exists": p.exists()}
    return out


def publish_agent_board_event(*, topic: str, subject: str, body: str, priority: str = "normal") -> bool:
    if _ecosystem_notifications_suppressed():
        return False
    res = _http_json(
        "POST",
        f"{AGENT_BOARD_URL}/api/messages",
        payload={"channel": "#twin-updates", "topic": topic, "subject": subject, "body": body, "priority": priority},
        timeout=0.8,
    )
    return bool(res)


def speak_alert(message: str) -> bool:
    if _ecosystem_notifications_suppressed():
        return False
    res = _http_json(
        "POST",
        f"{SPEECH_DAEMON_URL}/api/v1/notify",
        payload={"message": message, "source": SERVICE_ID},
        timeout=0.8,
    )
    return bool(res)
