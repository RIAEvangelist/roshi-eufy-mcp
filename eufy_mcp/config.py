"""Unified OS-native TWiN/Roshi-MCP storage paths and Eufy/camera constants."""

from __future__ import annotations

import os
import re
import sys
from pathlib import Path

EUFY_WEB_URL = "https://mysecurity.eufylife.com/"

SUPPORTED_PHOTO_EXTENSIONS: frozenset[str] = frozenset(
    {".jpg", ".jpeg", ".png", ".webp", ".heic", ".heif", ".gif", ".tif", ".tiff", ".bmp"}
)
SUPPORTED_VIDEO_EXTENSIONS: frozenset[str] = frozenset(
    {".mp4", ".mov", ".m4v", ".webm", ".mkv", ".avi", ".ts", ".3gp"}
)
SUPPORTED_MEDIA_EXTENSIONS: frozenset[str] = SUPPORTED_PHOTO_EXTENSIONS | SUPPORTED_VIDEO_EXTENSIONS
SUPPORTED_TRANSCRIPT_EXTENSIONS: frozenset[str] = frozenset({".json", ".srt", ".vtt", ".txt", ".md"})


def ensure_private_dir(path: Path) -> Path:
    path = path.expanduser()
    path.mkdir(parents=True, exist_ok=True)
    if os.name != "nt":
        try:
            os.chmod(path, 0o700)
        except OSError:
            pass
    return path


def tighten_file_permissions(path: Path) -> None:
    if os.name != "nt":
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass


def mask_rtsp_url(url: str) -> str:
    """Mask any userinfo password inside rtsp://user:pass@host/... URLs before logging or returning."""
    raw = (url or "").strip()
    if not raw:
        return ""
    return re.sub(r"(rtsp[s]?://[^:/\s@]+:)([^@\s]+)(@)", r"\1****\3", raw, flags=re.IGNORECASE)


def get_twin_roshi_root() -> Path:
    override = os.environ.get("TWIN_ROSHI_HOME", "").strip()
    if override:
        return Path(os.path.expanduser(override)).resolve()
    if sys.platform == "win32":
        local_app = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        return (Path(local_app) / "TWiN" / "Roshi-MCP").resolve()
    if sys.platform == "darwin":
        return (Path.home() / "Library" / "Application Support" / "TWiN" / "Roshi-MCP").resolve()
    xdg = os.environ.get("XDG_DATA_HOME") or str(Path.home() / ".local" / "share")
    return (Path(xdg) / "TWiN" / "Roshi-MCP").resolve()


def get_shared_dir() -> Path:
    return ensure_private_dir(get_twin_roshi_root() / "shared")


def get_default_home_dir() -> Path:
    override = os.environ.get("ROSHI_EUFY_HOME", "").strip()
    if override:
        return ensure_private_dir(Path(os.path.expanduser(override)).resolve())
    return ensure_private_dir(get_twin_roshi_root() / "eufy")


def get_default_config_dir() -> Path:
    override = os.environ.get("ROSHI_EUFY_STATE_DIR", "").strip()
    if override:
        return ensure_private_dir(Path(os.path.expanduser(override)).resolve())
    return ensure_private_dir(get_default_home_dir() / "state")


def get_default_vault_dir() -> Path:
    override = os.environ.get("ROSHI_EUFY_VAULT_DIR", "").strip()
    if override:
        return ensure_private_dir(Path(os.path.expanduser(override)).resolve())
    return ensure_private_dir(get_default_home_dir() / "vault")


def get_default_export_dir() -> Path:
    override = os.environ.get("ROSHI_EUFY_EXPORT_DIR", "").strip()
    if override:
        return ensure_private_dir(Path(os.path.expanduser(override)).resolve())
    return ensure_private_dir(get_default_home_dir() / "exports")


def get_default_logs_dir() -> Path:
    return ensure_private_dir(get_default_home_dir() / "logs")
