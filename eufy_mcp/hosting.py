"""Unified Local-Only / Intranet (LAN) Hosting & HTTP security hardening for Roshi's Eufy MCP."""

from __future__ import annotations

import datetime as dt
import hmac
import ipaddress
import json
import os
import secrets
import socket
import threading
import urllib.parse
from pathlib import Path
from typing import Any

from . import CANONICAL_HOSTNAME, CANONICAL_URL, DEFAULT_DASHBOARD_PORT, SERVICE_ID, SERVICE_NAME
from .config import ensure_private_dir, get_default_config_dir, tighten_file_permissions
from .roshi_ecosystem import register_with_server_manager

LOCAL_HOSTNAME = CANONICAL_HOSTNAME
DEFAULT_PORT = DEFAULT_DASHBOARD_PORT
TOKEN_ENV_VAR = "ROSHI_EUFY_DAEMON_TOKEN"
MCP_HTTP_ENV_VAR = "ROSHI_EUFY_MCP_HTTP"

_RFC1918_NETWORKS = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
)
_LOCK = threading.Lock()


def default_state_dir() -> Path:
    return get_default_config_dir()


def hosting_config_path(state_dir: Path | None = None) -> Path:
    return (state_dir or default_state_dir()).expanduser().resolve() / "hosting.json"


def generate_bearer_token() -> str:
    return f"rsh_{secrets.token_urlsafe(24)}"


def mask_token(token: str) -> str:
    clean = (token or "").strip()
    if not clean:
        return ""
    return f"{clean[:4]}...****" if len(clean) <= 8 else f"{clean[:4]}...{clean[-4:]}"


def is_rfc1918_ipv4(ip_str: str) -> bool:
    try:
        addr = ipaddress.IPv4Address((ip_str or "").strip())
    except ValueError:
        return False
    if addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_unspecified:
        return False
    return any(addr in net for net in _RFC1918_NETWORKS)


def detect_lan_ipv4_addresses() -> list[str]:
    found: list[str] = []
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ip = str(info[4][0]).strip()
            if ip and is_rfc1918_ipv4(ip) and ip not in found:
                found.append(ip)
    except OSError:
        pass
    return found


def is_loopback_address(ip: str | None) -> bool:
    raw = (ip or "").strip()
    if not raw:
        return False
    if raw.lower() == "localhost":
        return True
    if raw.startswith("::ffff:"):
        raw = raw[len("::ffff:") :]
    if "%" in raw:
        raw = raw.split("%", 1)[0]
    try:
        return ipaddress.ip_address(raw).is_loopback
    except ValueError:
        return False


def is_loopback_request(client_ip: str | None, headers: Any = None) -> bool:
    if not is_loopback_address(client_ip):
        return False
    if headers is not None:
        for hdr in ("X-Forwarded-For", "Forwarded", "CF-Connecting-IP", "X-Real-IP"):
            val = headers.get(hdr) if hasattr(headers, "get") else None
            if val:
                return False
    return True


def _strip_host_port(host_header: str) -> str:
    raw = (host_header or "").strip().lower()
    if raw.startswith("[") and "]" in raw:
        return raw[1 : raw.index("]")]
    return raw.split(":", 1)[0] if ":" in raw else raw


def is_trusted_host_header(host_header: str | None, *, allow_lan: bool = False) -> bool:
    if not host_header:
        return True
    host = _strip_host_port(host_header)
    if host in ("127.0.0.1", "localhost", "::1", LOCAL_HOSTNAME.lower()):
        return True
    return bool(allow_lan and is_rfc1918_ipv4(host))


def is_trusted_origin_header(origin_header: str | None, *, host_header: str | None = None, allow_lan: bool = False) -> bool:
    if not origin_header:
        return True
    parsed = urllib.parse.urlparse(origin_header)
    if parsed.scheme not in ("http", "https"):
        return False
    host = (parsed.hostname or "").lower()
    if not host:
        return False
    if is_loopback_address(host) or host == LOCAL_HOSTNAME.lower():
        return True
    if allow_lan and host_header:
        return host == _strip_host_port(host_header) and is_rfc1918_ipv4(host)
    return False


def is_mcp_http_enabled() -> bool:
    return (os.environ.get(MCP_HTTP_ENV_VAR) or "").strip().lower() in ("1", "true", "yes", "on")


def set_mcp_http_enabled(enabled: bool) -> dict[str, Any]:
    os.environ[MCP_HTTP_ENV_VAR] = "1" if enabled else "0"
    return {"mcp_http_enabled": bool(enabled), "env_var": MCP_HTTP_ENV_VAR}


def load_hosting_config(state_dir: Path | None = None) -> dict[str, Any]:
    base = ensure_private_dir(state_dir or default_state_dir())
    path = hosting_config_path(base)
    cfg: dict[str, Any] = {
        "mode": "local_only",
        "bind_host": "127.0.0.1",
        "port": DEFAULT_PORT,
        "require_auth": True,
        "token": "",
        "lan_ip": "",
        "updated_at": "",
    }
    if path.is_file():
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                cfg.update(raw)
        except Exception:
            pass
    env_tok = (os.environ.get(TOKEN_ENV_VAR) or "").strip()
    if env_tok:
        cfg["token"] = env_tok
    if cfg.get("mode") == "intranet":
        cfg["bind_host"] = "0.0.0.0"
        cfg["require_auth"] = True
        if not cfg.get("token"):
            cfg["token"] = generate_bearer_token()
    else:
        cfg["mode"] = "local_only"
        cfg["bind_host"] = "127.0.0.1"
    return cfg


def save_hosting_config(cfg: dict[str, Any], state_dir: Path | None = None) -> dict[str, Any]:
    base = ensure_private_dir(state_dir or default_state_dir())
    path = hosting_config_path(base)
    clean = dict(cfg)
    if clean.get("mode") == "intranet":
        clean["bind_host"] = "0.0.0.0"
        clean["require_auth"] = True
        if not clean.get("token"):
            clean["token"] = generate_bearer_token()
    else:
        clean["mode"] = "local_only"
        clean["bind_host"] = "127.0.0.1"
    clean["updated_at"] = dt.datetime.now(dt.timezone.utc).isoformat()
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(clean, indent=2) + "\n", encoding="utf-8")
    tighten_file_permissions(tmp)
    tmp.replace(path)
    tighten_file_permissions(path)
    return clean


def to_safe_hosting_dict(cfg: dict[str, Any], *, live_port: int | None = None) -> dict[str, Any]:
    mode = cfg.get("mode", "local_only")
    port = int(live_port or cfg.get("port") or DEFAULT_PORT)
    lan_ips = detect_lan_ipv4_addresses()
    tok = str(cfg.get("token") or "")
    return {
        "service_id": SERVICE_ID,
        "service_name": SERVICE_NAME,
        "mode": mode,
        "bind_host": cfg.get("bind_host", "127.0.0.1"),
        "port": port,
        "canonical_url": CANONICAL_URL,
        "hostname": LOCAL_HOSTNAME,
        "require_auth": bool(cfg.get("require_auth", True)),
        "token_configured": bool(tok),
        "token_preview": mask_token(tok),
        "mcp_http_enabled": is_mcp_http_enabled(),
        "lan_ips": lan_ips,
        "lan_url": f"http://{lan_ips[0]}:{port}/" if (mode == "intranet" and lan_ips) else None,
        "updated_at": cfg.get("updated_at") or "",
    }


def bind_http_server_with_fallback(host: str, port: int, handler_cls: Any, server_cls: Any) -> tuple[Any, int]:
    """Bind `host:port`, falling back to ephemeral port if occupied."""
    try:
        srv = server_cls((host, int(port)), handler_cls)
        return srv, int(srv.server_address[1])
    except OSError:
        srv = server_cls((host, 0), handler_cls)
        return srv, int(srv.server_address[1])


def verify_bearer_token(cfg: dict[str, Any], candidate: str | None) -> bool:
    tok = str(cfg.get("token") or "")
    cand = (candidate or "").strip()
    return bool(tok and cand and hmac.compare_digest(tok, cand))


def _pid_file(state_dir: Path | None = None) -> Path:
    return (state_dir or default_state_dir()).expanduser().resolve() / "daemon.pid"


def _port_file(state_dir: Path | None = None) -> Path:
    return (state_dir or default_state_dir()).expanduser().resolve() / "daemon.port"


def record_daemon_runtime(port: int, pid: int | None = None, state_dir: Path | None = None) -> None:
    base = ensure_private_dir(state_dir or default_state_dir())
    _pid_file(base).write_text(str(pid or os.getpid()), encoding="utf-8")
    _port_file(base).write_text(str(int(port)), encoding="utf-8")


def clear_daemon_runtime(state_dir: Path | None = None) -> None:
    for fn in (_pid_file(state_dir), _port_file(state_dir)):
        try:
            fn.unlink(missing_ok=True)
        except OSError:
            pass


def get_running_daemon_info(state_dir: Path | None = None) -> dict[str, Any]:
    base = ensure_private_dir(state_dir or default_state_dir())
    pf, ptf = _pid_file(base), _port_file(base)
    if not pf.is_file() or not ptf.is_file():
        return {"running": False, "pid": None, "port": None}
    try:
        pid = int(pf.read_text(encoding="utf-8").strip())
        port = int(ptf.read_text(encoding="utf-8").strip())
    except Exception:
        return {"running": False, "pid": None, "port": None}
    alive = False
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.35):
            alive = True
    except OSError:
        alive = False
    return {"running": alive, "pid": pid if alive else None, "port": port if alive else None}


def manage_hosting_action(
    action: str = "status",
    *,
    require_auth: bool = True,
    state_dir: Path | None = None,
) -> dict[str, Any]:
    act = (action or "status").strip().lower()
    with _LOCK:
        cfg = load_hosting_config(state_dir)
        if act == "status":
            rt = get_running_daemon_info(state_dir)
            return {**to_safe_hosting_dict(cfg, live_port=rt.get("port")), **rt}
        if act == "enable_intranet":
            cfg["mode"] = "intranet"
            cfg["require_auth"] = bool(require_auth)
            cfg = save_hosting_config(cfg, state_dir)
            register_with_server_manager(port=int(cfg["port"]), exposure_policy="intranet", auto_start=False)
            return {"status": "intranet_enabled", **to_safe_hosting_dict(cfg)}
        if act == "disable_intranet":
            cfg["mode"] = "local_only"
            cfg = save_hosting_config(cfg, state_dir)
            register_with_server_manager(port=int(cfg["port"]), exposure_policy="local_only", auto_start=False)
            return {"status": "local_only_restored", **to_safe_hosting_dict(cfg)}
        if act == "rotate_token":
            cfg["token"] = generate_bearer_token()
            cfg = save_hosting_config(cfg, state_dir)
            return {"status": "token_rotated", **to_safe_hosting_dict(cfg)}
        if act == "start":
            from .dashboard import ensure_dashboard_running

            return ensure_dashboard_running(state_dir=state_dir)
        if act == "stop":
            clear_daemon_runtime(state_dir)
            return {"status": "stopped", **to_safe_hosting_dict(cfg)}
        raise ValueError("action must be one of: status, start, stop, enable_intranet, disable_intranet, rotate_token")
