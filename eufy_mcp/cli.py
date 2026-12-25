"""CLI entrypoint for Roshi's Eufy & Camera Evidence MCP."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from . import CANONICAL_URL
from .config import get_default_config_dir, get_default_vault_dir
from .connectors import capture_rtsp_snapshot, connect_camera, seed_home_test_scenario, sync_local_archive_camera
from .correlator import correlate_contemporaneous_evidence
from .dashboard import serve_forever
from .desktop_app import launch_chromeless_dashboard
from .hosting import manage_hosting_action
from .policy import load_policy, save_policy
from .reporter import export_evidence_report, verify_evidence_bundle
from .server import run_doctor
from .vault import EufySafeVault
from .watcher import EufyWatchEngine


def _print(payload: Any) -> None:
    sys.stdout.write(json.dumps(payload, indent=2, default=str) + "\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="roshi-eufy-cli", description="Roshi's Eufy & Camera Evidence Safe Vault CLI")
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("doctor", help="Inspect vault, crypto, custody ledger, and hosting health")

    p_ht = sub.add_parser("home-test", help="Seed a self-contained home-testable Eufy + Photo + Person + Transcript scenario")
    p_ht.add_argument("--dir", dest="scenario_dir", default=None)

    p_cam = sub.add_parser("camera", help="Manage registered Eufy & companion cameras")
    cam_sub = p_cam.add_subparsers(dest="cam_action", required=True)
    cam_sub.add_parser("list")
    p_cc = cam_sub.add_parser("connect")
    p_cc.add_argument("--name", required=True)
    p_cc.add_argument("--source-type", default="simulated_home")
    p_cc.add_argument("--camera-id", default=None)
    p_cc.add_argument("--room", default="")
    p_cc.add_argument("--stream-url", default="")
    p_cc.add_argument("--watch-dir", default=None)
    p_cs = cam_sub.add_parser("sync")
    p_cs.add_argument("camera_id")
    p_cs.add_argument("--archive-dir", default=None)
    p_cr = cam_sub.add_parser("rtsp-snapshot")
    p_cr.add_argument("camera_id")
    p_cr.add_argument("--execute", action="store_true")

    p_sr = sub.add_parser("search", help="Search vaulted camera events")
    p_sr.add_argument("--query", default=None)
    p_sr.add_argument("--camera-id", default=None)
    p_sr.add_argument("--remote-status", default=None)
    p_sr.add_argument("--limit", type=int, default=50)

    p_cor = sub.add_parser("correlate", help="Correlate camera events with contemporaneous photos, person IDs & transcripts")
    p_cor.add_argument("--camera-id", default=None)
    p_cor.add_argument("--photos", default=None)
    p_cor.add_argument("--persons", default=None)
    p_cor.add_argument("--transcript", default=None)
    p_cor.add_argument("--window-seconds", type=float, default=300.0)
    p_cor.add_argument("--no-llm", action="store_true")

    p_rep = sub.add_parser("report", help="Preview or export SHA-256 forensic evidence report bundle")
    p_rep.add_argument("--title", default="Eufy Camera & Contemporaneous Evidence Report")
    p_rep.add_argument("--photos", default=None)
    p_rep.add_argument("--persons", default=None)
    p_rep.add_argument("--transcript", default=None)
    p_rep.add_argument("--output-dir", default=None)
    p_rep.add_argument("--pdf", action="store_true")
    p_rep.add_argument("--export", action="store_true", help="Write verified decrypted bundle instead of dry-run preview")
    p_rep.add_argument("--no-llm", action="store_true")

    sub.add_parser("verify-custody", help="Verify chained SHA-256 custody_events integrity")
    p_vb = sub.add_parser("verify-bundle", help="Verify an exported evidence report bundle offline")
    p_vb.add_argument("bundle_dir")

    p_w = sub.add_parser("watch", help="Watch folder polling status or single poll cycle")
    p_w.add_argument("watch_action", choices=("status", "poll"))

    p_pol = sub.add_parser("policy", help="Inspect or lock/unlock Safe Vault privacy policy")
    p_pol.add_argument("policy_action", choices=("show", "lock", "unlock"))

    p_h = sub.add_parser("hosting", help="Inspect, serve, or control LAN hosting")
    p_h.add_argument("hosting_action", choices=("status", "start", "stop", "serve", "enable-intranet", "disable-intranet", "rotate-token"))

    sub.add_parser("dashboard", help="Open Eufy Studio dashboard")

    args = parser.parse_args(argv)
    vault = EufySafeVault(vault_dir=get_default_vault_dir(), state_dir=get_default_config_dir())

    if args.cmd == "doctor":
        _print(run_doctor(vault=vault))
        return 0
    if args.cmd == "home-test":
        _print(seed_home_test_scenario(vault, scenario_dir=args.scenario_dir))
        return 0
    if args.cmd == "camera":
        if args.cam_action == "list":
            _print({"cameras": vault.list_cameras()})
            return 0
        if args.cam_action == "connect":
            _print(
                connect_camera(
                    vault,
                    name=args.name,
                    source_type=args.source_type,
                    camera_id=args.camera_id,
                    room=args.room,
                    stream_url=args.stream_url,
                    watch_dir=args.watch_dir,
                )
            )
            return 0
        if args.cam_action == "sync":
            cam = vault.get_camera(args.camera_id)
            if not cam:
                raise LookupError(f"Camera {args.camera_id!r} not found.")
            target = args.archive_dir or cam.get("watch_dir")
            if not target:
                raise ValueError("Specify --archive-dir or register camera with watch_dir.")
            _print(sync_local_archive_camera(vault, camera_id=args.camera_id, archive_dir=target))
            return 0
        if args.cam_action == "rtsp-snapshot":
            _print(capture_rtsp_snapshot(vault, camera_id=args.camera_id, dry_run=not args.execute))
            return 0
    if args.cmd == "search":
        _print({"events": vault.list_events(query=args.query, camera_id=args.camera_id, remote_status=args.remote_status, limit=args.limit)})
        return 0
    if args.cmd == "correlate":
        _print(
            correlate_contemporaneous_evidence(
                vault,
                camera_id=args.camera_id,
                photos_path=args.photos,
                persons_path=args.persons,
                transcript_path=args.transcript,
                window_seconds=args.window_seconds,
                use_local_llm=not args.no_llm,
            )
        )
        return 0
    if args.cmd == "report":
        _print(
            export_evidence_report(
                vault,
                title=args.title,
                photos_path=args.photos,
                persons_path=args.persons,
                transcript_path=args.transcript,
                output_dir=args.output_dir,
                include_pdf=args.pdf,
                dry_run=not args.export,
                confirm=bool(args.export),
                use_local_llm=not args.no_llm,
            )
        )
        return 0
    if args.cmd == "verify-custody":
        _print(vault.verify_custody_chain())
        return 0
    if args.cmd == "verify-bundle":
        res = verify_evidence_bundle(args.bundle_dir)
        _print(res)
        return 0 if res.get("valid") else 1
    if args.cmd == "watch":
        eng = EufyWatchEngine(vault)
        _print(eng.get_status() if args.watch_action == "status" else eng.poll_once())
        return 0
    if args.cmd == "policy":
        if args.policy_action == "show":
            _print(load_policy(vault.state_dir))
        elif args.policy_action == "lock":
            _print(save_policy({"locked": True}, state_dir=vault.state_dir, from_cli=True))
        else:
            _print(save_policy({"locked": False}, state_dir=vault.state_dir, from_cli=True))
        return 0
    if args.cmd == "hosting":
        if args.hosting_action == "serve":
            return serve_forever(state_dir=vault.state_dir)
        _print(manage_hosting_action(args.hosting_action.replace("-", "_"), state_dir=vault.state_dir))
        return 0
    if args.cmd == "dashboard":
        _print(launch_chromeless_dashboard(CANONICAL_URL))
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
