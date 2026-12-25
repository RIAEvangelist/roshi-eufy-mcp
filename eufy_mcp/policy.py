"""CLI-lockable privacy policy, non-destructive preservation guard, and PII redaction for Eufy Safe Vault."""

from __future__ import annotations

import copy
import datetime as dt
import json
import re
from pathlib import Path
from typing import Any

from .config import ensure_private_dir, get_default_config_dir, get_shared_dir, tighten_file_permissions


class PolicyLockedError(PermissionError):
    """Raised when an MCP caller attempts to weaken a CLI-locked Safe Vault privacy policy."""


class PolicyViolationError(PermissionError):
    """Raised when an action violates ignore-list or non-destructive Safe Vault rules."""


DEFAULT_POLICY: dict[str, Any] = {
    "version": 1,
    "locked": False,
    "strict_non_destructive_vault": True,
    "encrypt_vault_media_at_rest": True,
    "require_confirm_for_report_export": True,
    "ignore_cameras": [],
    "ignore_rooms": [],
    "ignore_persons": [],
    "ignore_keywords": [],
    "redaction_patterns": [],
    "updated_at": "",
}


def policy_path(state_dir: Path | None = None) -> Path:
    base = ensure_private_dir(Path(state_dir or get_default_config_dir()))
    return base / "privacy_policy.json"


def _load_shared_patterns() -> list[dict[str, Any]]:
    shared_file = get_shared_dir() / "privacy_patterns.json"
    if not shared_file.is_file():
        return []
    try:
        raw = json.loads(shared_file.read_text(encoding="utf-8"))
        if isinstance(raw, list):
            return [x for x in raw if isinstance(x, dict)]
        if isinstance(raw, dict) and isinstance(raw.get("patterns"), list):
            return [x for x in raw["patterns"] if isinstance(x, dict)]
    except Exception:
        pass
    return []


def load_policy(state_dir: Path | None = None) -> dict[str, Any]:
    path = policy_path(state_dir)
    pol = copy.deepcopy(DEFAULT_POLICY)
    if path.is_file():
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                pol.update(raw)
        except Exception:
            pass
    pol["strict_non_destructive_vault"] = True
    pol["require_confirm_for_report_export"] = True
    return pol


def save_policy(
    updates: dict[str, Any],
    *,
    state_dir: Path | None = None,
    from_cli: bool = False,
) -> dict[str, Any]:
    cur = load_policy(state_dir)
    if cur.get("locked") and not from_cli:
        raise PolicyLockedError(
            "Eufy Safe Vault privacy policy is CLI-locked. Unlock locally via `roshi-eufy-cli policy unlock`."
        )
    merged = dict(cur)
    for k, v in (updates or {}).items():
        if k in ("strict_non_destructive_vault", "require_confirm_for_report_export"):
            merged[k] = True
            continue
        if k == "locked" and not from_cli:
            if bool(v) is False:
                raise PolicyLockedError("Only the local CLI may unlock a locked Eufy Safe Vault privacy policy.")
            merged["locked"] = True
            continue
        if k in DEFAULT_POLICY:
            merged[k] = v
    merged["strict_non_destructive_vault"] = True
    merged["require_confirm_for_report_export"] = True
    merged["updated_at"] = dt.datetime.now(dt.timezone.utc).isoformat()
    path = policy_path(state_dir)
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(merged, indent=2) + "\n", encoding="utf-8")
    tighten_file_permissions(tmp)
    tmp.replace(path)
    tighten_file_permissions(path)
    return merged


def is_ignored(
    *,
    camera_name: str = "",
    camera_id: str = "",
    room: str = "",
    persons: list[str] | None = None,
    text: str = "",
    policy: dict[str, Any] | None = None,
) -> bool:
    pol = policy or DEFAULT_POLICY
    ign_cams = {str(x).strip().lower() for x in pol.get("ignore_cameras") or [] if str(x).strip()}
    if (camera_name and camera_name.strip().lower() in ign_cams) or (
        camera_id and camera_id.strip().lower() in ign_cams
    ):
        return True
    ign_rooms = {str(x).strip().lower() for x in pol.get("ignore_rooms") or [] if str(x).strip()}
    if room and room.strip().lower() in ign_rooms:
        return True
    ign_people = {str(x).strip().lower() for x in pol.get("ignore_persons") or [] if str(x).strip()}
    for person in persons or []:
        if str(person).strip().lower() in ign_people:
            return True
    lowered = (text or "").lower()
    for kw in pol.get("ignore_keywords") or []:
        clean = str(kw).strip().lower()
        if clean and clean in lowered:
            return True
    return False


def redact_text(text: str, policy: dict[str, Any] | None = None) -> str:
    """Apply local + shared redaction rules and mask RTSP credentials before LLM/report use."""
    out = str(text or "")
    if not out:
        return out
    out = re.sub(r"(rtsp[s]?://[^:/\s@]+:)([^@\s]+)(@)", r"\1****\3", out, flags=re.IGNORECASE)
    pol = policy or DEFAULT_POLICY
    rules: list[Any] = list(pol.get("redaction_patterns") or []) + _load_shared_patterns()
    for rule in rules:
        if isinstance(rule, str) and rule:
            try:
                out = re.sub(rule, "[REDACTED]", out)
            except re.error:
                out = out.replace(rule, "[REDACTED]")
        elif isinstance(rule, dict):
            pat = str(rule.get("pattern") or "")
            repl = str(rule.get("replacement") or "[REDACTED]")
            if pat:
                try:
                    out = re.sub(pat, repl, out)
                except re.error:
                    out = out.replace(pat, repl)
    return out
