"""Home-testable Eufy simulator, RTSP/archive/Bridge camera connectors & sibling camera vault bridge."""

from __future__ import annotations

import datetime as dt
import io
import json
import mimetypes
import shutil
import sqlite3
import subprocess
from pathlib import Path
from typing import Any

from PIL import Image, ImageDraw

from .config import EUFY_WEB_URL, SUPPORTED_MEDIA_EXTENSIONS, SUPPORTED_VIDEO_EXTENSIONS, mask_rtsp_url
from .policy import PolicyViolationError
from .roshi_ecosystem import discover_sibling_vault_roots
from .setup_window import find_app_mode_browser
from .twin_bridge_client import TwinBridgeClient
from .vault import EufySafeVault


def _make_sample_jpeg(label: str, *, bg: tuple[int, int, int] = (20, 32, 52), accent: tuple[int, int, int] = (212, 168, 67)) -> bytes:
    img = Image.new("RGB", (640, 360), bg)
    d = ImageDraw.Draw(img)
    d.rectangle([20, 20, 620, 340], outline=accent, width=4)
    d.rectangle([40, 40, 320, 88], fill=(10, 14, 24), outline=accent, width=2)
    d.text((52, 54), label[:36], fill=(240, 244, 248))
    d.ellipse([440, 120, 560, 240], fill=(38, 92, 138), outline=accent, width=4)
    buf = io.BytesIO()
    img.save(buf, format="JPEG", quality=90)
    return buf.getvalue()


def connect_camera(
    vault: EufySafeVault,
    *,
    name: str,
    source_type: str = "simulated_home",
    camera_id: str | None = None,
    serial: str = "",
    room: str = "",
    stream_url: str = "",
    watch_dir: str | None = None,
    metadata: dict[str, Any] | None = None,
) -> dict[str, Any]:
    stype = (source_type or "simulated_home").strip().lower()
    valid = {"simulated_home", "local_archive", "rtsp", "eufy_web", "google_cameras"}
    if stype not in valid:
        raise ValueError(f"source_type must be one of {sorted(valid)}")
    if stype == "local_archive" and not watch_dir:
        raise ValueError("watch_dir is required for source_type='local_archive'.")
    if stype == "rtsp" and not stream_url:
        raise ValueError("stream_url is required for source_type='rtsp'.")
    cam = vault.register_camera(
        camera_id=camera_id,
        name=name,
        source_type=stype,
        serial=serial,
        location_room=room,
        stream_url=stream_url,
        watch_dir=str(Path(watch_dir).expanduser().resolve()) if watch_dir else "",
        metadata=metadata,
    )
    return {"status": "connected", "camera": cam}


def open_eufy_web_login(*, profile_dir: str | None = None) -> dict[str, Any]:
    """Open user-controlled Eufy Security web login without storing passwords."""
    exe, browser = find_app_mode_browser()
    if not exe:
        return {"status": "browser_unavailable", "url": EUFY_WEB_URL}
    args = [exe, f"--app={EUFY_WEB_URL}"]
    if profile_dir:
        args.append(f"--user-data-dir={profile_dir}")
    subprocess.Popen(args)
    return {"status": "opened", "browser": browser, "url": EUFY_WEB_URL}


def seed_home_test_scenario(
    vault: EufySafeVault,
    *,
    scenario_dir: str | Path | None = None,
    base_utc: str = "2026-12-25T18:00:00+00:00",
) -> dict[str, Any]:
    """Generate a self-contained, 100% home-testable Eufy + Photo + Person-ID + Transcript evidence set.

    No physical Eufy HomeBase or cloud token is required to exercise ingestion, AES-256-GCM sealing,
    remote deletion survival, cross-evidence correlation, and SHA-256 report export.
    """
    base_dir = Path(scenario_dir).expanduser().resolve() if scenario_dir else (vault.vault_dir / "home_test_fixture")
    eufy_dir = base_dir / "eufy_archive"
    photos_dir = base_dir / "photos"
    eufy_dir.mkdir(parents=True, exist_ok=True)
    photos_dir.mkdir(parents=True, exist_ok=True)

    t0 = dt.datetime.fromisoformat(base_utc.replace("Z", "+00:00"))
    ts1 = (t0).isoformat()
    ts2 = (t0 + dt.timedelta(seconds=42)).isoformat()
    ts_photo = (t0 + dt.timedelta(seconds=25)).isoformat()

    cam1 = vault.register_camera(
        camera_id="eufy_front_door_sim",
        name="Front Doorbell Eufy (Home Test)",
        serial="T8210-SIM-001",
        source_type="simulated_home",
        location_room="Front Porch",
        watch_dir=str(eufy_dir),
    )
    cam2 = vault.register_camera(
        camera_id="eufy_back_yard_sim",
        name="Backyard Floodlight Eufy (Home Test)",
        serial="T8420-SIM-002",
        source_type="simulated_home",
        location_room="Rear Patio",
        watch_dir=str(eufy_dir),
    )

    f1 = eufy_dir / "front_door_motion_001.jpg"
    f1.write_bytes(_make_sample_jpeg("EUFY FRONT PORCH MOTION 18:00:00Z"))
    f1_meta = eufy_dir / "front_door_motion_001.json"
    f1_meta.write_text(
        json.dumps(
            {
                "camera_id": cam1["camera_id"],
                "remote_id": "eufy-rem-001",
                "captured_utc": ts1,
                "person_matches": [{"person_id": "p_visitor_alex", "name": "Alex Rivera", "confidence": 0.91}],
                "scene_summary": "Visitor carrying white parcel approached front porch door and rang bell.",
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    f2 = eufy_dir / "backyard_gate_002.jpg"
    f2.write_bytes(_make_sample_jpeg("EUFY REAR PATIO GATE 18:00:42Z", bg=(24, 20, 42)))
    f2_meta = eufy_dir / "backyard_gate_002.json"
    f2_meta.write_text(
        json.dumps(
            {
                "camera_id": cam2["camera_id"],
                "remote_id": "eufy-rem-002",
                "captured_utc": ts2,
                "person_matches": [{"person_id": "p_visitor_alex", "name": "Alex Rivera", "confidence": 0.87}],
                "scene_summary": "Side gate latch opened 42 seconds after front doorbell trigger.",
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    # Matching contemporaneous phone photo (simulating Google Photos / Takeout / phone capture)
    ph1 = photos_dir / "porch_handheld_photo.jpg"
    ph1.write_bytes(_make_sample_jpeg("HANDHELD PHONE PHOTO 18:00:25Z", bg=(16, 40, 34), accent=(52, 211, 153)))
    photos_manifest = base_dir / "photos_manifest.json"
    photos_manifest.write_text(
        json.dumps(
            {
                "photos": [
                    {
                        "photo_id": "gp-handheld-001",
                        "path": str(ph1),
                        "captured_utc": ts_photo,
                        "caption": "Close-up handheld photo of person stepping onto porch holding envelope",
                        "person_ids": ["Alex Rivera"],
                    }
                ]
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    persons_file = base_dir / "person_ids.json"
    persons_file.write_text(
        json.dumps(
            {
                "observations": [
                    {
                        "observation_id": "face-001",
                        "person_id": "p_visitor_alex",
                        "name": "Alex Rivera",
                        "captured_utc": (t0 + dt.timedelta(seconds=18)).isoformat(),
                        "confidence": 0.91,
                        "source": "face_id_local",
                    }
                ]
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    transcript_file = base_dir / "transcript_turns.json"
    transcript_file.write_text(
        json.dumps(
            {
                "recording_start_utc": base_utc,
                "turns": [
                    {
                        "turn_id": "T0001",
                        "speaker": "Resident",
                        "start": 10.0,
                        "end": 18.0,
                        "text": "Who is at the front porch door right now?",
                    },
                    {
                        "turn_id": "T0002",
                        "speaker": "Alex Rivera",
                        "start": 20.0,
                        "end": 34.0,
                        "text": "It is Alex delivering the signed lease notice to the side gate box.",
                    },
                ],
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    sync_res = sync_local_archive_camera(vault, camera_id=cam1["camera_id"], archive_dir=eufy_dir, filter_camera_id=True)
    sync_res2 = sync_local_archive_camera(vault, camera_id=cam2["camera_id"], archive_dir=eufy_dir, filter_camera_id=True)

    return {
        "status": "home_test_ready",
        "scenario_dir": str(base_dir),
        "cameras": [cam1, cam2],
        "vaulted_events": [*sync_res["vaulted_events"], *sync_res2["vaulted_events"]],
        "photos_manifest_path": str(photos_manifest),
        "person_ids_path": str(persons_file),
        "transcript_path": str(transcript_file),
        "next_steps": [
            f"Run correlate_contemporaneous_evidence with photos_path={photos_manifest}, persons_path={persons_file}, transcript_path={transcript_file}",
            "Run export_evidence_report(dry_run=True) to preview the redacted SHA-256 report.",
        ],
    }


def sync_local_archive_camera(
    vault: EufySafeVault,
    *,
    camera_id: str,
    archive_dir: str | Path,
    filter_camera_id: bool = False,
    reconcile_missing: bool = True,
) -> dict[str, Any]:
    """Ingest camera media + optional JSON sidecars from a local/NAS/HomeBase folder into encrypted vault."""
    cam = vault.get_camera(camera_id)
    if not cam:
        raise LookupError(f"Camera {camera_id!r} not found.")
    root = Path(archive_dir).expanduser().resolve()
    if not root.is_dir():
        raise FileNotFoundError(f"Archive directory not found: {root}")

    seen_remote_ids: set[str] = set()
    vaulted: list[dict[str, Any]] = []
    skipped_ignored = 0

    for fp in sorted(root.rglob("*")):
        if not fp.is_file() or fp.suffix.lower() not in SUPPORTED_MEDIA_EXTENSIONS:
            continue
        sidecar: dict[str, Any] = {}
        sc_path = fp.with_suffix(".json")
        if sc_path.is_file():
            try:
                sidecar = json.loads(sc_path.read_text(encoding="utf-8"))
            except Exception:
                sidecar = {}
        if filter_camera_id and sidecar.get("camera_id") and sidecar["camera_id"] != camera_id:
            continue
        rid = str(sidecar.get("remote_id") or fp.relative_to(root).as_posix())
        seen_remote_ids.add(rid)
        cap_utc = str(
            sidecar.get("captured_utc")
            or dt.datetime.fromtimestamp(fp.stat().st_mtime, tz=dt.timezone.utc).isoformat()
        )
        mime, _ = mimetypes.guess_type(str(fp))
        kind = "clip" if fp.suffix.lower() in SUPPORTED_VIDEO_EXTENSIONS else "photo"
        try:
            ev = vault.capture_event(
                camera_id=camera_id,
                raw_bytes=fp.read_bytes(),
                filename=fp.name,
                captured_utc=cap_utc,
                media_kind=kind,
                mime_type=mime or ("video/mp4" if kind == "clip" else "image/jpeg"),
                remote_id=rid,
                person_matches=sidecar.get("person_matches") or [],
                transcript_text=str(sidecar.get("transcript_text") or ""),
                scene_summary=str(sidecar.get("scene_summary") or ""),
                metadata={"source_path": str(fp)},
            )
            vaulted.append(ev)
        except PolicyViolationError:
            skipped_ignored += 1

    reconcile = (
        vault.reconcile_remote_events(camera_id, seen_remote_ids)
        if reconcile_missing
        else {"camera_id": camera_id, "newly_deleted_remotely_count": 0, "vault_deleted_count": 0}
    )
    return {
        "status": "ok",
        "camera_id": camera_id,
        "archive_dir": str(root),
        "vaulted_count": len(vaulted),
        "vaulted_events": vaulted,
        "skipped_ignored": skipped_ignored,
        "reconciliation": reconcile,
    }


def capture_rtsp_snapshot(
    vault: EufySafeVault,
    *,
    camera_id: str,
    dry_run: bool = True,
    timeout: float = 12.0,
) -> dict[str, Any]:
    """Capture one live RTSP frame from a local Eufy HomeBase/Indoor Cam stream via ffmpeg."""
    cam = vault.get_camera(camera_id, include_secret_url=True)
    if not cam:
        raise LookupError(f"Camera {camera_id!r} not found.")
    raw_url = str(cam.get("stream_url") or "")
    if not raw_url:
        raise ValueError(f"Camera {camera_id!r} has no stream_url configured.")
    if dry_run:
        return {
            "status": "dry_run_preview",
            "camera_id": camera_id,
            "masked_stream_url": mask_rtsp_url(raw_url),
            "ffmpeg_available": bool(shutil.which("ffmpeg")),
        }
    ffmpeg = shutil.which("ffmpeg")
    if not ffmpeg:
        return {
            "status": "ffmpeg_unavailable",
            "camera_id": camera_id,
            "masked_stream_url": mask_rtsp_url(raw_url),
            "message": "Install ffmpeg on PATH for live RTSP capture, or use simulated_home / local_archive ingestion.",
        }
    cmd = [ffmpeg, "-y", "-rtsp_transport", "tcp", "-i", raw_url, "-frames:v", "1", "-f", "image2pipe", "-vcodec", "mjpeg", "pipe:1"]
    try:
        proc = subprocess.run(cmd, capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return {"status": "rtsp_timeout", "camera_id": camera_id, "masked_stream_url": mask_rtsp_url(raw_url)}
    if proc.returncode != 0 or not proc.stdout:
        return {
            "status": "rtsp_error",
            "camera_id": camera_id,
            "masked_stream_url": mask_rtsp_url(raw_url),
            "error": (proc.stderr.decode("utf-8", "replace")[-300:] or "No frame captured"),
        }
    ev = vault.capture_event(
        camera_id=camera_id,
        raw_bytes=proc.stdout,
        filename=f"{camera_id}_{dt.datetime.now(dt.timezone.utc).strftime('%Y%m%d_%H%M%S')}.jpg",
        media_kind="rtsp_frame",
        mime_type="image/jpeg",
        scene_summary="Single RTSP frame captured via local ffmpeg.",
    )
    return {"status": "captured", "event": ev}


def sync_eufy_web_bridge(*, limit: int = 20) -> dict[str, Any]:
    """Check whether TWiN's Bridge has a live signed-in mysecurity.eufylife.com tab (non-intrusive)."""
    client = TwinBridgeClient()
    if not client.is_reachable():
        return {
            "status": "twin_bridge_unreachable",
            "eufy_web_url": EUFY_WEB_URL,
            "next_steps": [
                "Open mysecurity.eufylife.com in your Chrome profile connected to TWiN's Bridge or call open_eufy_web_login.",
                "Alternatively use simulated_home or local_archive / RTSP capture cleanly offline.",
            ],
        }
    tab = client.find_tab("mysecurity.eufylife.com")
    if not tab:
        return {
            "status": "eufy_web_not_open",
            "eufy_web_url": EUFY_WEB_URL,
            "next_steps": [f"Sign in natively at {EUFY_WEB_URL} and re-run sync."],
        }
    return {"status": "eufy_web_tab_detected", "tab": {"id": tab.get("id"), "url": tab.get("url")}, "limit": int(limit)}


def import_google_cameras_sibling_vault(
    vault: EufySafeVault,
    *,
    sibling_vault_dir: str | Path | None = None,
    limit: int = 50,
) -> dict[str, Any]:
    """Read-only bridge importing non-ignored camera snapshots from sibling roshi-google-cameras-mcp."""
    sib_root = Path(sibling_vault_dir).expanduser().resolve() if sibling_vault_dir else Path(
        discover_sibling_vault_roots()["google_cameras"]["path"]
    )
    db = sib_root / "vault.db"
    if not db.is_file():
        return {"status": "sibling_vault_not_found", "path": str(db), "imported_count": 0}

    cam = vault.register_camera(
        camera_id="google_cameras_bridge",
        name="Google Cameras Sibling Bridge",
        source_type="google_cameras",
        location_room="Integrated Home",
    )
    imported = 0
    skipped = 0
    conn = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    try:
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        if "snapshots" in tables:
            rows = conn.execute("SELECT * FROM snapshots ORDER BY id DESC LIMIT ?", (int(limit),)).fetchall()
            for r in rows:
                rd = dict(r)
                fpath = Path(str(rd.get("file_path") or rd.get("snapshot_path") or ""))
                if not fpath.is_file():
                    continue
                try:
                    vault.capture_event(
                        camera_id=cam["camera_id"],
                        raw_bytes=fpath.read_bytes(),
                        filename=fpath.name,
                        captured_utc=str(rd.get("captured_at") or rd.get("created_at") or ""),
                        remote_id=f"gcam:{rd.get('id')}",
                        scene_summary=str(rd.get("vlm_summary") or rd.get("description") or ""),
                        metadata={"sibling_source": "roshi-google-cameras-mcp", "camera": rd.get("camera_name", "")},
                    )
                    imported += 1
                except PolicyViolationError:
                    skipped += 1
    finally:
        conn.close()
    return {"status": "ok", "vault_db": str(db), "imported_count": imported, "skipped_ignored": skipped}
