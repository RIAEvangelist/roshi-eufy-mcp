"""Crash-safe folder & camera event watch engine for Roshi's Eufy Safe Vault."""

from __future__ import annotations

import datetime as dt
import json
from pathlib import Path
from typing import Any

from .config import ensure_private_dir
from .connectors import sync_local_archive_camera
from .roshi_ecosystem import publish_agent_board_event, speak_alert
from .vault import EufySafeVault


class EufyWatchEngine:
    """Polls registered `local_archive` / `simulated_home` watch dirs and persists custody-safe deltas."""

    def __init__(self, vault: EufySafeVault) -> None:
        self.vault = vault
        self.state_file = ensure_private_dir(vault.state_dir) / "watcher_state.json"

    def get_status(self) -> dict[str, Any]:
        data: dict[str, Any] = {"last_run_utc": "", "total_cycles": 0}
        if self.state_file.is_file():
            try:
                data.update(json.loads(self.state_file.read_text(encoding="utf-8")))
            except Exception:
                pass
        cams = [c for c in self.vault.list_cameras() if c.get("watch_dir")]
        return {**data, "watched_cameras_count": len(cams), "watched_camera_ids": [c["camera_id"] for c in cams]}

    def poll_once(self, *, notify: bool = True) -> dict[str, Any]:
        new_events = 0
        rem_deleted = 0
        results: list[dict[str, Any]] = []
        for cam in self.vault.list_cameras():
            wdir = str(cam.get("watch_dir") or "").strip()
            if not wdir or not Path(wdir).is_dir():
                continue
            res = sync_local_archive_camera(
                self.vault,
                camera_id=cam["camera_id"],
                archive_dir=wdir,
                filter_camera_id=(cam.get("source_type") == "simulated_home"),
                reconcile_missing=True,
            )
            fresh = [e for e in res["vaulted_events"] if not e.get("deduplicated")]
            new_events += len(fresh)
            del_n = int((res.get("reconciliation") or {}).get("newly_deleted_remotely_count") or 0)
            rem_deleted += del_n
            results.append(
                {
                    "camera_id": cam["camera_id"],
                    "new_vaulted": len(fresh),
                    "newly_deleted_remotely": del_n,
                }
            )

        prev = self.get_status()
        state_doc = {
            "last_run_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
            "total_cycles": int(prev.get("total_cycles") or 0) + 1,
            "last_new_vaulted": new_events,
            "last_deleted_remotely": rem_deleted,
        }
        self.state_file.write_text(json.dumps(state_doc, indent=2) + "\n", encoding="utf-8")

        if notify and rem_deleted > 0:
            publish_agent_board_event(
                topic="eufy.custody_alert",
                subject=f"Eufy Safe Vault preserved {rem_deleted} remotely deleted event(s)",
                body=f"Safe Vault kept {rem_deleted} newly flagged remotely deleted camera clips intact with SHA-256 custody.",
                priority="high",
            )
            speak_alert(f"Eufy Safe Vault preserved {rem_deleted} remotely deleted camera event.")

        return {"status": "ok", "new_vaulted_count": new_events, "newly_deleted_remotely_count": rem_deleted, "cameras": results}
