"""Forensic SHA-256 Evidence Report Writer & offline bundle verifier for Roshi's Eufy MCP."""

from __future__ import annotations

import datetime as dt
import hashlib
import html
import json
import uuid
from pathlib import Path
from typing import Any

from .config import get_default_export_dir
from .correlator import correlate_contemporaneous_evidence
from .policy import PolicyViolationError, load_policy
from .vault import EufySafeVault

UNOFFICIAL_NOTICE = (
    "UNOFFICIAL AUTOMATED EVIDENCE CORRELATION REPORT — REQUIRES HUMAN & COUNSEL REVIEW BEFORE FILING."
)


def _render_report_markdown(
    *,
    report_id: str,
    title: str,
    created_utc: str,
    correlation: dict[str, Any],
    custody: dict[str, Any],
    evidence_files: list[dict[str, Any]],
) -> str:
    reasoning = correlation.get("reasoning") or {}
    lines = [
        f"# {title}",
        "",
        f"> **{UNOFFICIAL_NOTICE}**",
        "",
        f"- **Report ID:** `{report_id}`",
        f"- **Generated (UTC):** `{created_utc}`",
        f"- **Events Vaulted:** {correlation.get('event_count', 0)}",
        f"- **Cross-Evidence Links (Photos / Person-IDs / Transcripts):** {correlation.get('total_corroborations', 0)}",
        f"- **Reasoning Mode:** `{reasoning.get('mode', 'deterministic_only')}`"
        + (f" (`{reasoning.get('model')}`)" if reasoning.get("model") else ""),
        f"- **Custody Chain Valid:** `{custody.get('valid')}` (`{custody.get('chain_length', 0)}` events, head `{custody.get('head_hash', '')[:16]}...`)",
        "",
        "## Synthesis",
        "",
        str(reasoning.get("narrative") or ""),
        "",
        "## Chronological Evidence Timeline",
        "",
    ]
    for idx, entry in enumerate(correlation.get("timeline") or [], start=1):
        lines.append(f"### {idx}. {entry['captured_utc']} - {entry['camera_name']} (`{entry['event_id']}`)")
        lines.append(f"- **File:** `{entry['filename']}` | **SHA-256:** `{entry['sha256_original']}`")
        lines.append(f"- **Remote Status:** `{entry['remote_status']}` | **Vault Retained:** `{entry['vault_retained']}`")
        if entry.get("persons"):
            lines.append(f"- **Person IDs:** {', '.join(entry['persons'])}")
        if entry.get("scene_summary"):
            lines.append(f"- **Scene Summary:** {entry['scene_summary']}")
        for cor in entry.get("corroborations") or []:
            delta = cor.get("delta_seconds", 0.0)
            if cor["kind"] == "transcript":
                lines.append(f"  - **Transcript ({delta:+.1f}s)** `{cor['id']}` ({cor.get('speaker','')}): {cor.get('text','')}")
            elif cor["kind"] == "photo":
                lines.append(f"  - **Photo ({delta:+.1f}s)** `{cor['id']}` (`{cor.get('sha256','')[:16]}...`): {cor.get('summary','')}")
            else:
                lines.append(f"  - **Person-ID ({delta:+.1f}s)** `{cor['id']}`: {cor.get('name','')} (conf={cor.get('confidence',0)})")
        lines.append("")

    if evidence_files:
        lines.extend(["## Verified Decrypted Artifacts", ""])
        for ef in evidence_files:
            lines.append(f"- `{ef['relative_path']}` (`{ef['byte_size']}` bytes) - SHA-256 `{ef['sha256_original']}`")
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def _render_report_html(*, title: str, markdown_text: str, correlation: dict[str, Any], custody: dict[str, Any]) -> str:
    esc_title = html.escape(title)
    esc_notice = html.escape(UNOFFICIAL_NOTICE)
    reasoning = html.escape(str((correlation.get("reasoning") or {}).get("narrative") or ""))
    rows: list[str] = []
    for entry in correlation.get("timeline") or []:
        cor_items = "".join(
            f"<li><strong>{html.escape(c['kind'])}</strong> ({c.get('delta_seconds', 0):+.1f}s): "
            f"{html.escape(str(c.get('text') or c.get('summary') or c.get('name') or ''))}</li>"
            for c in (entry.get("corroborations") or [])
        )
        rows.append(
            f"<article class='card'>"
            f"<h3>{html.escape(entry['captured_utc'])} - {html.escape(entry['camera_name'])}</h3>"
            f"<p><code>{html.escape(entry['event_id'])}</code> | Status: <strong>{html.escape(entry['remote_status'])}</strong> | SHA-256: <code>{html.escape(entry['sha256_original'][:24])}...</code></p>"
            f"<p>{html.escape(entry.get('scene_summary') or '')}</p>"
            f"<ul>{cor_items or '<li>No contemporaneous external links</li>'}</ul>"
            f"</article>"
        )
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{esc_title}</title>
<style>
body{{margin:0;background:#0a0e17;color:#eef2f8;font-family:system-ui,-apple-system,Segoe UI,sans-serif;line-height:1.5;padding:24px}}
main{{max-width:960px;margin:0 auto}}
.banner{{border:1px solid #d4a843;background:#161d2e;padding:12px 16px;border-radius:10px;color:#f5d57a;font-weight:600;margin-bottom:20px}}
.card{{background:#111827;border:1px solid #263248;border-radius:12px;padding:16px;margin-bottom:14px}}
pre{{white-space:pre-wrap;background:#0f1624;padding:14px;border-radius:10px;border:1px solid #243047}}
code{{color:#93c5fd}}
</style>
</head>
<body>
<main>
<h1>{esc_title}</h1>
<div class="banner" role="note">{esc_notice}</div>
<p>Custody chain valid: <strong>{html.escape(str(custody.get('valid')))}</strong> ({custody.get('chain_length', 0)} records)</p>
<section aria-label="Synthesis"><h2>Synthesis</h2><pre>{reasoning}</pre></section>
<section aria-label="Timeline"><h2>Timeline ({correlation.get('event_count', 0)} events)</h2>{''.join(rows)}</section>
</main>
</body>
</html>
"""


def export_evidence_report(
    vault: EufySafeVault,
    *,
    title: str = "Eufy Camera & Contemporaneous Evidence Report",
    camera_id: str | None = None,
    photos_path: str | Path | None = None,
    persons_path: str | Path | None = None,
    transcript_path: str | Path | None = None,
    window_seconds: float = 300.0,
    output_dir: str | Path | None = None,
    include_pdf: bool = False,
    dry_run: bool = True,
    confirm: bool = False,
    use_local_llm: bool = True,
) -> dict[str, Any]:
    """Preview or write a verifiable forensic evidence report bundle (`report.md`, `report.html`, `manifest.json`)."""
    pol = load_policy(vault.state_dir)
    corr = correlate_contemporaneous_evidence(
        vault,
        camera_id=camera_id,
        photos_path=photos_path,
        persons_path=persons_path,
        transcript_path=transcript_path,
        window_seconds=window_seconds,
        persist_links=not dry_run,
        use_local_llm=use_local_llm,
    )
    custody = vault.verify_custody_chain()
    report_id = f"rep_{uuid.uuid4().hex[:10]}"
    now = dt.datetime.now(dt.timezone.utc).isoformat()

    if dry_run:
        md_preview = _render_report_markdown(
            report_id=report_id,
            title=title,
            created_utc=now,
            correlation=corr,
            custody=custody,
            evidence_files=[],
        )
        return {
            "status": "dry_run_preview",
            "report_id": report_id,
            "notice": UNOFFICIAL_NOTICE,
            "event_count": corr["event_count"],
            "total_corroborations": corr["total_corroborations"],
            "custody_chain_valid": custody["valid"],
            "markdown_preview": md_preview[:2500],
            "next_steps": ["Call export_evidence_report(..., dry_run=False, confirm=True) to decrypt proofs and write bundle."],
        }

    if pol.get("require_confirm_for_report_export", True) and not confirm:
        raise PolicyViolationError("Decrypted evidence report export requires confirm=True when dry_run=False.")

    out_root = Path(output_dir).expanduser().resolve() if output_dir else get_default_export_dir()
    bundle_dir = out_root / f"eufy_report_{report_id}"
    ev_dir = bundle_dir / "evidence"
    ev_dir.mkdir(parents=True, exist_ok=True)

    evidence_files: list[dict[str, Any]] = []
    warnings: list[str] = []
    for entry in corr.get("timeline") or []:
        ev_id = entry["event_id"]
        plain = vault.read_decrypted_bytes(ev_id)
        safe_name = f"{ev_id}_{Path(entry['filename']).name}"
        out_fp = ev_dir / safe_name
        out_fp.write_bytes(plain)
        sha_disk = hashlib.sha256(plain).hexdigest()
        evidence_files.append(
            {
                "event_id": ev_id,
                "relative_path": f"evidence/{safe_name}",
                "sha256_original": sha_disk,
                "byte_size": len(plain),
                "remote_status": entry["remote_status"],
            }
        )

    md_text = _render_report_markdown(
        report_id=report_id,
        title=title,
        created_utc=now,
        correlation=corr,
        custody=custody,
        evidence_files=evidence_files,
    )
    html_text = _render_report_html(title=title, markdown_text=md_text, correlation=corr, custody=custody)
    md_path = bundle_dir / "report.md"
    html_path = bundle_dir / "report.html"
    md_path.write_text(md_text, encoding="utf-8")
    html_path.write_text(html_text, encoding="utf-8")

    files_written: dict[str, str] = {"markdown": str(md_path), "html": str(html_path)}
    if include_pdf:
        try:
            from reportlab.lib.pagesizes import letter
            from reportlab.pdfgen import canvas

            pdf_path = bundle_dir / "report.pdf"
            c = canvas.Canvas(str(pdf_path), pagesize=letter)
            y = 750
            for ln in md_text.splitlines():
                if y < 60:
                    c.showPage()
                    y = 750
                c.drawString(48, y, ln[:95])
                y -= 13
            c.save()
            files_written["pdf"] = str(pdf_path)
        except Exception as exc:
            warnings.append(f"Optional PDF skipped: {exc}")

    manifest_doc = {
        "report_id": report_id,
        "title": title,
        "created_utc": now,
        "notice": UNOFFICIAL_NOTICE,
        "custody_chain": custody,
        "report_hashes": {
            k: hashlib.sha256(Path(v).read_bytes()).hexdigest()
            for k, v in files_written.items()
        },
        "evidence_files": evidence_files,
    }
    manifest_bytes = json.dumps(manifest_doc, indent=2, ensure_ascii=False).encode("utf-8")
    manifest_path = bundle_dir / "manifest.json"
    manifest_path.write_bytes(manifest_bytes)
    manifest_sha = hashlib.sha256(manifest_bytes).hexdigest()
    files_written["manifest"] = str(manifest_path)

    vault.record_report_run(
        report_id=report_id,
        title=title,
        event_count=corr["event_count"],
        bundle_dir=str(bundle_dir),
        manifest_sha256=manifest_sha,
        ai_model=str((corr.get("reasoning") or {}).get("model") or ""),
    )
    return {
        "status": "exported",
        "report_id": report_id,
        "notice": UNOFFICIAL_NOTICE,
        "bundle_dir": str(bundle_dir),
        "manifest_sha256": manifest_sha,
        "files": files_written,
        "evidence_count": len(evidence_files),
        "warnings": warnings,
    }


def verify_evidence_bundle(bundle_dir: str | Path) -> dict[str, Any]:
    """Independently verify every report file & decrypted artifact inside an exported evidence bundle."""
    bdir = Path(bundle_dir).expanduser().resolve()
    mpath = bdir / "manifest.json"
    if not mpath.is_file():
        return {"valid": False, "error": f"manifest.json not found in {bdir}"}
    manifest = json.loads(mpath.read_text(encoding="utf-8"))
    failures: list[str] = []

    for key, exp_sha in (manifest.get("report_hashes") or {}).items():
        ext = {"markdown": "report.md", "html": "report.html", "pdf": "report.pdf"}.get(key, key)
        fp = bdir / ext
        if not fp.is_file():
            failures.append(f"Missing report artifact: {ext}")
            continue
        actual = hashlib.sha256(fp.read_bytes()).hexdigest()
        if actual != exp_sha:
            failures.append(f"SHA-256 mismatch on {ext}")

    checked_ev = 0
    for ef in manifest.get("evidence_files") or []:
        rel = str(ef.get("relative_path") or "")
        fp = (bdir / rel).resolve()
        if not fp.is_file():
            failures.append(f"Missing evidence file: {rel}")
            continue
        actual = hashlib.sha256(fp.read_bytes()).hexdigest()
        if actual != ef.get("sha256_original"):
            failures.append(f"SHA-256 mismatch on {rel}")
        checked_ev += 1

    return {
        "valid": len(failures) == 0,
        "bundle_dir": str(bdir),
        "checked_evidence_files": checked_ev,
        "failures": failures,
    }
