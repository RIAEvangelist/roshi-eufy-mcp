"""SQLite WAL + FTS5 encrypted Safe Vault and chained SHA-256 custody ledger for Roshi's Eufy MCP."""

from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import json
import sqlite3
import threading
import uuid
from pathlib import Path
from typing import Any

from .config import (
    ensure_private_dir,
    get_default_config_dir,
    get_default_vault_dir,
    mask_rtsp_url,
    tighten_file_permissions,
)
from .crypto import decrypt_bytes, encrypt_bytes, get_crypto_status, get_or_create_master_key
from .policy import PolicyViolationError, is_ignored, load_policy


def _utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat()


def _parse_utc_epoch(ts: str | None) -> float | None:
    raw = (ts or "").strip()
    if not raw:
        return None
    try:
        norm = raw[:-1] + "+00:00" if raw.endswith("Z") else raw
        parsed = dt.datetime.fromisoformat(norm)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=dt.timezone.utc)
        return parsed.timestamp()
    except Exception:
        return None


def _compute_custody_hash(
    *,
    seq: int,
    prev_hash: str,
    event_id: str,
    action: str,
    sha256_original: str,
    recorded_utc: str,
    detail_json: str,
) -> str:
    payload = "|".join(
        [
            str(seq),
            prev_hash,
            event_id,
            action,
            sha256_original,
            recorded_utc,
            detail_json,
        ]
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


class EufySafeVault:
    """Thread-safe encrypted Eufy & multi-camera Safe Vault with non-destructive SHA-256 custody."""

    def __init__(
        self,
        *,
        vault_dir: Path | None = None,
        state_dir: Path | None = None,
    ) -> None:
        self.vault_dir = ensure_private_dir(Path(vault_dir) if vault_dir else get_default_vault_dir())
        self.state_dir = ensure_private_dir(Path(state_dir) if state_dir else get_default_config_dir())
        self.blobs_dir = ensure_private_dir(self.vault_dir / "blobs")
        self.db_path = self.vault_dir / "vault.db"
        self._lock = threading.RLock()
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=15.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA foreign_keys=ON")
        return conn

    def _init_db(self) -> None:
        with self._lock, self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS cameras (
                    camera_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    serial TEXT NOT NULL DEFAULT '',
                    source_type TEXT NOT NULL,
                    location_room TEXT NOT NULL DEFAULT '',
                    stream_url TEXT NOT NULL DEFAULT '',
                    watch_dir TEXT NOT NULL DEFAULT '',
                    enabled INTEGER NOT NULL DEFAULT 1,
                    metadata_json TEXT NOT NULL DEFAULT '{}',
                    created_utc TEXT NOT NULL,
                    last_sync_utc TEXT NOT NULL DEFAULT ''
                );

                CREATE TABLE IF NOT EXISTS events (
                    event_id TEXT PRIMARY KEY,
                    camera_id TEXT NOT NULL,
                    camera_name TEXT NOT NULL DEFAULT '',
                    room TEXT NOT NULL DEFAULT '',
                    source_type TEXT NOT NULL,
                    remote_id TEXT NOT NULL DEFAULT '',
                    filename TEXT NOT NULL,
                    media_kind TEXT NOT NULL DEFAULT 'photo',
                    mime_type TEXT NOT NULL DEFAULT 'image/jpeg',
                    captured_utc TEXT NOT NULL,
                    captured_epoch REAL,
                    vaulted_utc TEXT NOT NULL,
                    sha256_original TEXT NOT NULL,
                    byte_size INTEGER NOT NULL,
                    blob_path TEXT NOT NULL,
                    person_matches_json TEXT NOT NULL DEFAULT '[]',
                    transcript_text TEXT NOT NULL DEFAULT '',
                    scene_summary TEXT NOT NULL DEFAULT '',
                    metadata_json TEXT NOT NULL DEFAULT '{}',
                    remote_status TEXT NOT NULL DEFAULT 'present',
                    remote_deleted_utc TEXT NOT NULL DEFAULT '',
                    vault_retained INTEGER NOT NULL DEFAULT 1,
                    FOREIGN KEY (camera_id) REFERENCES cameras(camera_id)
                );

                CREATE INDEX IF NOT EXISTS idx_events_cam ON events(camera_id);
                CREATE INDEX IF NOT EXISTS idx_events_sha ON events(sha256_original);
                CREATE INDEX IF NOT EXISTS idx_events_epoch ON events(captured_epoch);
                CREATE INDEX IF NOT EXISTS idx_events_remote_status ON events(remote_status);

                CREATE VIRTUAL TABLE IF NOT EXISTS events_fts USING fts5(
                    event_id UNINDEXED,
                    camera_name,
                    room,
                    filename,
                    persons,
                    transcript_text,
                    scene_summary
                );

                CREATE TABLE IF NOT EXISTS custody_events (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    prev_hash TEXT NOT NULL,
                    event_id TEXT NOT NULL,
                    action TEXT NOT NULL,
                    sha256_original TEXT NOT NULL DEFAULT '',
                    recorded_utc TEXT NOT NULL,
                    detail_json TEXT NOT NULL DEFAULT '{}',
                    event_hash TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS corroborations (
                    corrob_id TEXT PRIMARY KEY,
                    event_id TEXT NOT NULL,
                    evidence_kind TEXT NOT NULL,
                    evidence_id TEXT NOT NULL,
                    captured_utc TEXT NOT NULL,
                    delta_seconds REAL NOT NULL DEFAULT 0.0,
                    confidence REAL NOT NULL DEFAULT 1.0,
                    summary TEXT NOT NULL DEFAULT '',
                    sha256_ref TEXT NOT NULL DEFAULT '',
                    metadata_json TEXT NOT NULL DEFAULT '{}',
                    created_utc TEXT NOT NULL,
                    FOREIGN KEY (event_id) REFERENCES events(event_id)
                );

                CREATE TABLE IF NOT EXISTS report_runs (
                    report_id TEXT PRIMARY KEY,
                    title TEXT NOT NULL,
                    created_utc TEXT NOT NULL,
                    event_count INTEGER NOT NULL,
                    bundle_dir TEXT NOT NULL,
                    manifest_sha256 TEXT NOT NULL,
                    ai_model TEXT NOT NULL DEFAULT '',
                    review_status TEXT NOT NULL DEFAULT 'unofficial_automated_draft'
                );
                """
            )
        tighten_file_permissions(self.db_path)

    def _append_custody(
        self,
        conn: sqlite3.Connection,
        *,
        event_id: str,
        action: str,
        sha256_original: str = "",
        detail: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        row = conn.execute("SELECT seq, event_hash FROM custody_events ORDER BY seq DESC LIMIT 1").fetchone()
        prev_hash = str(row["event_hash"]) if row else ("0" * 64)
        next_seq = (int(row["seq"]) + 1) if row else 1
        recorded_utc = _utc_now()
        detail_json = json.dumps(detail or {}, sort_keys=True, ensure_ascii=False)
        ev_hash = _compute_custody_hash(
            seq=next_seq,
            prev_hash=prev_hash,
            event_id=event_id,
            action=action,
            sha256_original=sha256_original,
            recorded_utc=recorded_utc,
            detail_json=detail_json,
        )
        conn.execute(
            """
            INSERT INTO custody_events (seq, prev_hash, event_id, action, sha256_original, recorded_utc, detail_json, event_hash)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (next_seq, prev_hash, event_id, action, sha256_original, recorded_utc, detail_json, ev_hash),
        )
        return {"seq": next_seq, "prev_hash": prev_hash, "event_hash": ev_hash, "action": action}

    def register_camera(
        self,
        *,
        camera_id: str | None = None,
        name: str,
        source_type: str,
        serial: str = "",
        location_room: str = "",
        stream_url: str = "",
        watch_dir: str = "",
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        pol = load_policy(self.state_dir)
        cid = (camera_id or f"cam_{uuid.uuid4().hex[:10]}").strip()
        if is_ignored(camera_name=name, camera_id=cid, room=location_room, policy=pol):
            raise PolicyViolationError(f"Camera {name!r} ({location_room or 'unassigned'}) is blocked by privacy policy.")
        now = _utc_now()
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO cameras (camera_id, name, serial, source_type, location_room, stream_url, watch_dir, metadata_json, created_utc, last_sync_utc)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(camera_id) DO UPDATE SET
                    name=excluded.name,
                    serial=excluded.serial,
                    source_type=excluded.source_type,
                    location_room=excluded.location_room,
                    stream_url=excluded.stream_url,
                    watch_dir=excluded.watch_dir,
                    metadata_json=excluded.metadata_json,
                    last_sync_utc=excluded.last_sync_utc
                """,
                (
                    cid,
                    name.strip(),
                    serial.strip(),
                    source_type.strip(),
                    location_room.strip(),
                    stream_url.strip(),
                    watch_dir.strip(),
                    json.dumps(metadata or {}, ensure_ascii=False),
                    now,
                    now,
                ),
            )
            self._append_custody(
                conn,
                event_id=cid,
                action="CAMERA_REGISTERED",
                detail={"name": name.strip(), "source_type": source_type.strip(), "room": location_room.strip()},
            )
        return self.get_camera(cid) or {}

    def get_camera(self, camera_id: str, *, include_secret_url: bool = False) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM cameras WHERE camera_id = ?", (camera_id,)).fetchone()
        if not row:
            return None
        d = dict(row)
        d["metadata"] = json.loads(d.pop("metadata_json") or "{}")
        if not include_secret_url:
            d["stream_url"] = mask_rtsp_url(d.get("stream_url") or "")
        return d

    def list_cameras(self) -> list[dict[str, Any]]:
        pol = load_policy(self.state_dir)
        with self._lock, self._connect() as conn:
            rows = conn.execute("SELECT * FROM cameras ORDER BY created_utc ASC").fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            d = dict(r)
            if is_ignored(camera_name=d["name"], camera_id=d["camera_id"], room=d["location_room"], policy=pol):
                continue
            d["metadata"] = json.loads(d.pop("metadata_json") or "{}")
            d["stream_url"] = mask_rtsp_url(d.get("stream_url") or "")
            out.append(d)
        return out

    def capture_event(
        self,
        *,
        camera_id: str,
        raw_bytes: bytes,
        filename: str,
        captured_utc: str | None = None,
        media_kind: str = "photo",
        mime_type: str = "image/jpeg",
        remote_id: str = "",
        person_matches: list[dict[str, Any] | str] | None = None,
        transcript_text: str = "",
        scene_summary: str = "",
        metadata: dict[str, Any] | None = None,
        remote_status: str = "present",
    ) -> dict[str, Any]:
        cam = self.get_camera(camera_id)
        if not cam:
            raise LookupError(f"Camera {camera_id!r} not found.")
        pol = load_policy(self.state_dir)
        person_names = [
            p if isinstance(p, str) else str(p.get("name") or p.get("person_id") or "")
            for p in (person_matches or [])
        ]
        combined_txt = " ".join([filename, transcript_text, scene_summary, *person_names])
        if is_ignored(
            camera_name=cam["name"],
            camera_id=camera_id,
            room=cam.get("location_room") or "",
            persons=person_names,
            text=combined_txt,
            policy=pol,
        ):
            raise PolicyViolationError("Captured event blocked by Eufy Safe Vault privacy ignore policy.")

        sha256_orig = hashlib.sha256(raw_bytes).hexdigest()
        cap_ts = (captured_utc or _utc_now()).strip()
        cap_epoch = _parse_utc_epoch(cap_ts)
        with self._lock, self._connect() as conn:
            existing = conn.execute(
                "SELECT * FROM events WHERE camera_id = ? AND sha256_original = ?",
                (camera_id, sha256_orig),
            ).fetchone()
            if existing:
                ev = self._row_to_event_dict(existing)
                ev["deduplicated"] = True
                return ev

            event_id = f"ev_{uuid.uuid4().hex[:12]}"
            key = get_or_create_master_key(self.state_dir)
            blob = encrypt_bytes(raw_bytes, key, aad=f"{event_id}|{sha256_orig}".encode("utf-8"))
            blob_path = self.blobs_dir / f"{event_id}.enc"
            blob_path.write_bytes(blob)
            tighten_file_permissions(blob_path)

            vaulted_ts = _utc_now()
            pm_json = json.dumps(person_matches or [], ensure_ascii=False)
            meta_json = json.dumps(metadata or {}, ensure_ascii=False)
            conn.execute(
                """
                INSERT INTO events (
                    event_id, camera_id, camera_name, room, source_type, remote_id, filename,
                    media_kind, mime_type, captured_utc, captured_epoch, vaulted_utc,
                    sha256_original, byte_size, blob_path, person_matches_json,
                    transcript_text, scene_summary, metadata_json, remote_status, vault_retained
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)
                """,
                (
                    event_id,
                    camera_id,
                    cam["name"],
                    cam.get("location_room") or "",
                    cam["source_type"],
                    remote_id.strip(),
                    Path(filename).name,
                    media_kind,
                    mime_type,
                    cap_ts,
                    cap_epoch,
                    vaulted_ts,
                    sha256_orig,
                    len(raw_bytes),
                    str(blob_path),
                    pm_json,
                    transcript_text,
                    scene_summary,
                    meta_json,
                    remote_status,
                ),
            )
            conn.execute(
                """
                INSERT INTO events_fts (event_id, camera_name, room, filename, persons, transcript_text, scene_summary)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event_id,
                    cam["name"],
                    cam.get("location_room") or "",
                    Path(filename).name,
                    ", ".join(x for x in person_names if x),
                    transcript_text,
                    scene_summary,
                ),
            )
            self._append_custody(
                conn,
                event_id=event_id,
                action="EVENT_VAULTED",
                sha256_original=sha256_orig,
                detail={
                    "camera_id": camera_id,
                    "camera_name": cam["name"],
                    "filename": Path(filename).name,
                    "byte_size": len(raw_bytes),
                },
            )
        res = self.get_event(event_id) or {}
        res["deduplicated"] = False
        return res

    def _row_to_event_dict(self, row: sqlite3.Row) -> dict[str, Any]:
        d = dict(row)
        d["person_matches"] = json.loads(d.pop("person_matches_json") or "[]")
        d["metadata"] = json.loads(d.pop("metadata_json") or "{}")
        d["vault_retained"] = bool(d.get("vault_retained", 1))
        return d

    def get_event(self, event_id: str) -> dict[str, Any] | None:
        pol = load_policy(self.state_dir)
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM events WHERE event_id = ?", (event_id,)).fetchone()
        if not row:
            return None
        ev = self._row_to_event_dict(row)
        p_names = [
            p if isinstance(p, str) else str(p.get("name") or p.get("person_id") or "")
            for p in ev.get("person_matches") or []
        ]
        if is_ignored(
            camera_name=ev["camera_name"],
            camera_id=ev["camera_id"],
            room=ev["room"],
            persons=p_names,
            text=f"{ev['filename']} {ev['transcript_text']} {ev['scene_summary']}",
            policy=pol,
        ):
            raise PolicyViolationError("Event access blocked by Eufy Safe Vault privacy policy.")
        return ev

    def list_events(
        self,
        *,
        camera_id: str | None = None,
        remote_status: str | None = None,
        query: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        pol = load_policy(self.state_dir)
        with self._lock, self._connect() as conn:
            if query and query.strip():
                sql = """
                    SELECT e.* FROM events e
                    JOIN events_fts f ON e.event_id = f.event_id
                    WHERE events_fts MATCH ?
                """
                params: list[Any] = [query.strip()]
                if camera_id:
                    sql += " AND e.camera_id = ?"
                    params.append(camera_id)
                if remote_status:
                    sql += " AND e.remote_status = ?"
                    params.append(remote_status)
                sql += " ORDER BY COALESCE(e.captured_epoch, 0) DESC LIMIT ?"
                params.append(int(limit))
                rows = conn.execute(sql, params).fetchall()
            else:
                sql = "SELECT * FROM events WHERE 1=1"
                params = []
                if camera_id:
                    sql += " AND camera_id = ?"
                    params.append(camera_id)
                if remote_status:
                    sql += " AND remote_status = ?"
                    params.append(remote_status)
                sql += " ORDER BY COALESCE(captured_epoch, 0) DESC LIMIT ?"
                params.append(int(limit))
                rows = conn.execute(sql, params).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            ev = self._row_to_event_dict(r)
            p_names = [
                p if isinstance(p, str) else str(p.get("name") or p.get("person_id") or "")
                for p in ev.get("person_matches") or []
            ]
            if is_ignored(
                camera_name=ev["camera_name"],
                camera_id=ev["camera_id"],
                room=ev["room"],
                persons=p_names,
                text=f"{ev['filename']} {ev['transcript_text']} {ev['scene_summary']}",
                policy=pol,
            ):
                continue
            out.append(ev)
        return out

    def read_decrypted_bytes(self, event_id: str) -> bytes:
        ev = self.get_event(event_id)
        if not ev:
            raise LookupError(f"Event {event_id!r} not found.")
        blob_path = Path(ev["blob_path"])
        if not blob_path.is_file():
            raise FileNotFoundError(f"Encrypted blob missing for {event_id}: {blob_path}")
        key = get_or_create_master_key(self.state_dir)
        aad = f"{ev['event_id']}|{ev['sha256_original']}".encode("utf-8")
        plain = decrypt_bytes(blob_path.read_bytes(), key, aad=aad)
        actual_sha = hashlib.sha256(plain).hexdigest()
        if not hmac.compare_digest(actual_sha, ev["sha256_original"]):
            raise ValueError(f"SHA-256 mismatch on decrypted blob for {event_id}")
        return plain

    def reconcile_remote_events(
        self,
        camera_id: str,
        seen_remote_ids: set[str],
        *,
        status_when_missing: str = "deleted_remotely",
    ) -> dict[str, Any]:
        """Flag source/remote deletions while strictly preserving encrypted Safe Vault blobs."""
        now = _utc_now()
        newly_flagged: list[str] = []
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT event_id, remote_id, sha256_original, remote_status FROM events WHERE camera_id = ? AND remote_id != ''",
                (camera_id,),
            ).fetchall()
            for r in rows:
                rid = str(r["remote_id"])
                if rid not in seen_remote_ids and r["remote_status"] == "present":
                    conn.execute(
                        "UPDATE events SET remote_status = ?, remote_deleted_utc = ?, vault_retained = 1 WHERE event_id = ?",
                        (status_when_missing, now, r["event_id"]),
                    )
                    self._append_custody(
                        conn,
                        event_id=str(r["event_id"]),
                        action="REMOTE_DELETION_DETECTED",
                        sha256_original=str(r["sha256_original"]),
                        detail={"remote_id": rid, "preserved_in_vault": True},
                    )
                    newly_flagged.append(str(r["event_id"]))
            total_retained = conn.execute(
                "SELECT COUNT(*) FROM events WHERE camera_id = ? AND vault_retained = 1", (camera_id,)
            ).fetchone()[0]
        return {
            "camera_id": camera_id,
            "newly_deleted_remotely_count": len(newly_flagged),
            "newly_deleted_event_ids": newly_flagged,
            "vault_retained_count": int(total_retained),
            "vault_deleted_count": 0,
        }

    def add_corroboration(
        self,
        *,
        event_id: str,
        evidence_kind: str,
        evidence_id: str,
        captured_utc: str,
        delta_seconds: float,
        confidence: float,
        summary: str,
        sha256_ref: str = "",
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        cid = f"cor_{uuid.uuid4().hex[:10]}"
        now = _utc_now()
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO corroborations (
                    corrob_id, event_id, evidence_kind, evidence_id, captured_utc,
                    delta_seconds, confidence, summary, sha256_ref, metadata_json, created_utc
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    cid,
                    event_id,
                    evidence_kind,
                    evidence_id,
                    captured_utc,
                    float(delta_seconds),
                    float(confidence),
                    summary,
                    sha256_ref,
                    json.dumps(metadata or {}, ensure_ascii=False),
                    now,
                ),
            )
            self._append_custody(
                conn,
                event_id=event_id,
                action="CORROBORATION_LINKED",
                sha256_original=sha256_ref,
                detail={"corrob_id": cid, "kind": evidence_kind, "delta_seconds": round(float(delta_seconds), 2)},
            )
        return {
            "corrob_id": cid,
            "event_id": event_id,
            "evidence_kind": evidence_kind,
            "evidence_id": evidence_id,
            "captured_utc": captured_utc,
            "delta_seconds": float(delta_seconds),
            "confidence": float(confidence),
            "summary": summary,
            "sha256_ref": sha256_ref,
        }

    def list_corroborations(self, *, event_id: str | None = None) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            if event_id:
                rows = conn.execute(
                    "SELECT * FROM corroborations WHERE event_id = ? ORDER BY ABS(delta_seconds) ASC",
                    (event_id,),
                ).fetchall()
            else:
                rows = conn.execute("SELECT * FROM corroborations ORDER BY created_utc DESC LIMIT 200").fetchall()
        return [
            {**dict(r), "metadata": json.loads(r["metadata_json"] or "{}")}
            for r in rows
        ]

    def record_report_run(
        self,
        *,
        report_id: str,
        title: str,
        event_count: int,
        bundle_dir: str,
        manifest_sha256: str,
        ai_model: str = "",
        review_status: str = "unofficial_automated_draft",
    ) -> dict[str, Any]:
        now = _utc_now()
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO report_runs (report_id, title, created_utc, event_count, bundle_dir, manifest_sha256, ai_model, review_status)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (report_id, title, now, int(event_count), bundle_dir, manifest_sha256, ai_model, review_status),
            )
            self._append_custody(
                conn,
                event_id=report_id,
                action="REPORT_EXPORTED",
                sha256_original=manifest_sha256,
                detail={"title": title, "event_count": int(event_count), "review_status": review_status},
            )
        return {
            "report_id": report_id,
            "title": title,
            "created_utc": now,
            "event_count": int(event_count),
            "bundle_dir": bundle_dir,
            "manifest_sha256": manifest_sha256,
            "review_status": review_status,
        }

    def list_report_runs(self, limit: int = 25) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM report_runs ORDER BY created_utc DESC LIMIT ?", (int(limit),)
            ).fetchall()
        return [dict(r) for r in rows]

    def verify_custody_chain(self) -> dict[str, Any]:
        with self._lock, self._connect() as conn:
            rows = conn.execute("SELECT * FROM custody_events ORDER BY seq ASC").fetchall()
        expected_prev = "0" * 64
        broken_at: list[int] = []
        for r in rows:
            seq = int(r["seq"])
            if str(r["prev_hash"]) != expected_prev:
                broken_at.append(seq)
                break
            expected_hash = _compute_custody_hash(
                seq=seq,
                prev_hash=expected_prev,
                event_id=str(r["event_id"]),
                action=str(r["action"]),
                sha256_original=str(r["sha256_original"] or ""),
                recorded_utc=str(r["recorded_utc"]),
                detail_json=str(r["detail_json"] or "{}"),
            )
            if not hmac.compare_digest(expected_hash, str(r["event_hash"])):
                broken_at.append(seq)
                break
            expected_prev = expected_hash
        return {
            "valid": len(broken_at) == 0,
            "chain_length": len(rows),
            "head_hash": expected_prev if rows else "",
            "broken_sequences": broken_at,
        }

    def get_summary(self) -> dict[str, Any]:
        chain = self.verify_custody_chain()
        crypto = get_crypto_status(self.state_dir)
        with self._lock, self._connect() as conn:
            cam_n = conn.execute("SELECT COUNT(*) FROM cameras").fetchone()[0]
            ev_n = conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
            del_n = conn.execute("SELECT COUNT(*) FROM events WHERE remote_status = 'deleted_remotely'").fetchone()[0]
            cor_n = conn.execute("SELECT COUNT(*) FROM corroborations").fetchone()[0]
            rep_n = conn.execute("SELECT COUNT(*) FROM report_runs").fetchone()[0]
        return {
            "vault_dir": str(self.vault_dir),
            "cameras_count": int(cam_n),
            "events_count": int(ev_n),
            "remotely_deleted_preserved_count": int(del_n),
            "corroborations_count": int(cor_n),
            "report_runs_count": int(rep_n),
            "custody_chain": chain,
            "crypto": crypto,
        }
