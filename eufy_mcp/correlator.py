"""Contemporaneous Photo, Person-ID & Transcript correlator with privacy-redacted local AI reasoning."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import re
import urllib.request
from pathlib import Path
from typing import Any

from .config import SUPPORTED_PHOTO_EXTENSIONS
from .policy import load_policy, redact_text
from .roshi_ecosystem import discover_running_local_llm_endpoint, get_local_opener
from .vault import EufySafeVault, _parse_utc_epoch


def _epoch_to_iso(epoch: float) -> str:
    return dt.datetime.fromtimestamp(epoch, tz=dt.timezone.utc).isoformat()


def _parse_hms_seconds(ts_str: str) -> float:
    parts = ts_str.replace(",", ".").split(":")
    if len(parts) == 3:
        return int(parts[0]) * 3600 + int(parts[1]) * 60 + float(parts[2])
    if len(parts) == 2:
        return int(parts[0]) * 60 + float(parts[1])
    return float(parts[0])


def load_photo_evidence(photos_path: str | Path | None) -> list[dict[str, Any]]:
    if not photos_path:
        return []
    p = Path(photos_path).expanduser().resolve()
    items: list[dict[str, Any]] = []
    if p.is_file() and p.suffix.lower() == ".json":
        doc = json.loads(p.read_text(encoding="utf-8"))
        rows = doc.get("photos") or doc.get("items") or (doc if isinstance(doc, list) else [])
        for idx, r in enumerate(rows):
            if not isinstance(r, dict):
                continue
            fpath = Path(str(r.get("path") or ""))
            sha = str(r.get("sha256") or "")
            if not sha and fpath.is_file():
                sha = hashlib.sha256(fpath.read_bytes()).hexdigest()
            cap = str(r.get("captured_utc") or r.get("created_at") or "")
            ep = _parse_utc_epoch(cap)
            if ep is None and fpath.is_file():
                ep = fpath.stat().st_mtime
                cap = _epoch_to_iso(ep)
            items.append(
                {
                    "evidence_id": str(r.get("photo_id") or r.get("media_id") or f"photo_{idx + 1}"),
                    "captured_utc": cap,
                    "epoch": ep,
                    "caption": str(r.get("caption") or r.get("scene_summary") or fpath.name),
                    "person_ids": [str(x) for x in (r.get("person_ids") or [])],
                    "sha256": sha,
                    "path": str(fpath) if fpath else "",
                }
            )
    elif p.is_dir():
        for idx, fp in enumerate(sorted(p.rglob("*"))):
            if not fp.is_file() or fp.suffix.lower() not in SUPPORTED_PHOTO_EXTENSIONS:
                continue
            ep = fp.stat().st_mtime
            items.append(
                {
                    "evidence_id": f"photo_{idx + 1}",
                    "captured_utc": _epoch_to_iso(ep),
                    "epoch": ep,
                    "caption": fp.name,
                    "person_ids": [],
                    "sha256": hashlib.sha256(fp.read_bytes()).hexdigest(),
                    "path": str(fp),
                }
            )
    return items


def load_person_observations(persons_path: str | Path | None) -> list[dict[str, Any]]:
    if not persons_path:
        return []
    p = Path(persons_path).expanduser().resolve()
    if not p.is_file():
        return []
    doc = json.loads(p.read_text(encoding="utf-8"))
    rows = doc.get("observations") or doc.get("matches") or (doc if isinstance(doc, list) else [])
    out: list[dict[str, Any]] = []
    for idx, r in enumerate(rows):
        if not isinstance(r, dict):
            continue
        cap = str(r.get("captured_utc") or r.get("timestamp") or "")
        out.append(
            {
                "evidence_id": str(r.get("observation_id") or r.get("person_id") or f"person_{idx + 1}"),
                "name": str(r.get("name") or r.get("person_id") or "Unknown Person"),
                "captured_utc": cap,
                "epoch": _parse_utc_epoch(cap),
                "confidence": float(r.get("confidence") or 0.0),
                "source": str(r.get("source") or "local_person_id"),
            }
        )
    return out


def load_transcript_segments(
    transcript_path: str | Path | None,
    *,
    default_start_utc: str | None = None,
) -> list[dict[str, Any]]:
    if not transcript_path:
        return []
    p = Path(transcript_path).expanduser().resolve()
    if not p.is_file():
        return []
    base_ep = _parse_utc_epoch(default_start_utc) or p.stat().st_mtime
    suf = p.suffix.lower()
    out: list[dict[str, Any]] = []

    if suf == ".json":
        doc = json.loads(p.read_text(encoding="utf-8"))
        rec_start = doc.get("recording_start_utc") or doc.get("start_utc") or default_start_utc
        rec_ep = _parse_utc_epoch(rec_start) or base_ep
        turns = doc.get("turns") if isinstance(doc, dict) else (doc if isinstance(doc, list) else [])
        for idx, t in enumerate(turns or []):
            if not isinstance(t, dict):
                continue
            ep = _parse_utc_epoch(t.get("captured_utc"))
            if ep is None:
                start_sec = float(t.get("start") or (float(t.get("start_ms") or 0) / 1000.0))
                ep = rec_ep + start_sec
            out.append(
                {
                    "evidence_id": str(t.get("turn_id") or f"T{idx + 1:04d}"),
                    "speaker": str(t.get("speaker") or "Speaker"),
                    "text": str(t.get("text") or "").strip(),
                    "captured_utc": _epoch_to_iso(ep),
                    "epoch": ep,
                }
            )
    elif suf in (".srt", ".vtt"):
        raw = p.read_text(encoding="utf-8", errors="replace")
        blocks = re.split(r"\r?\n\s*\r?\n", raw.strip())
        for idx, blk in enumerate(blocks):
            lines = [ln.strip() for ln in blk.splitlines() if ln.strip()]
            m = None
            text_lines: list[str] = []
            for ln in lines:
                if "-->" in ln and m is None:
                    m = re.search(r"(\d{1,2}:\d{2}:\d{2}[.,]\d{1,3}|\d{1,2}:\d{2}[.,]\d{1,3})\s*-->", ln)
                elif not ln.isdigit() and ln != "WEBVTT":
                    text_lines.append(ln)
            if m and text_lines:
                ep = base_ep + _parse_hms_seconds(m.group(1))
                out.append(
                    {
                        "evidence_id": f"CAP_{idx + 1:04d}",
                        "speaker": "Speaker",
                        "text": " ".join(text_lines),
                        "captured_utc": _epoch_to_iso(ep),
                        "epoch": ep,
                    }
                )
    else:
        for idx, ln in enumerate(p.read_text(encoding="utf-8", errors="replace").splitlines()):
            clean = ln.strip()
            if clean:
                ep = base_ep + idx * 5.0
                out.append(
                    {
                        "evidence_id": f"LINE_{idx + 1:04d}",
                        "speaker": "Transcript",
                        "text": clean,
                        "captured_utc": _epoch_to_iso(ep),
                        "epoch": ep,
                    }
                )
    return out


def _reason_with_local_llm(
    redacted_timeline: list[dict[str, Any]],
    *,
    llm_info: dict[str, str] | None = None,
    timeout: float = 45.0,
) -> dict[str, Any]:
    """Synthesize factual contemporaneous observations strictly from redacted entries via local Model Manager."""
    vlm = llm_info or discover_running_local_llm_endpoint()
    if not vlm:
        return {
            "mode": "deterministic_only",
            "model": None,
            "narrative": _deterministic_summary(redacted_timeline),
        }

    ep = vlm["endpoint"].rstrip("/")
    chat_url = ep if ep.endswith("/chat/completions") else (f"{ep}/chat/completions" if ep.endswith("/v1") else f"{ep}/v1/chat/completions")
    sys_prompt = (
        "You are a forensic evidence timeline analyst inside Roshi's Eufy MCP. "
        "Summarize ONLY exact timestamps, camera rooms, redacted person labels, matching photos, "
        "and transcript excerpts given in the input JSON. NEVER speculate or invent unstated identities."
    )
    payload = {
        "model": vlm["model"],
        "temperature": 0.1,
        "max_tokens": 500,
        "messages": [
            {"role": "system", "content": sys_prompt},
            {"role": "user", "content": json.dumps({"timeline": redacted_timeline}, ensure_ascii=False)},
        ],
    }
    req = urllib.request.Request(
        chat_url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with get_local_opener().open(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        choices = data.get("choices") or []
        txt = str((((choices[0] if choices else {}).get("message") or {}).get("content")) or "").strip()
        if txt:
            return {"mode": "local_llm", "model": vlm["model"], "narrative": txt}
    except Exception:
        pass
    return {
        "mode": "deterministic_only",
        "model": vlm.get("model"),
        "narrative": _deterministic_summary(redacted_timeline),
    }


def _deterministic_summary(timeline: list[dict[str, Any]]) -> str:
    if not timeline:
        return "No vaulted camera events available for contemporaneous correlation."
    lines = [
        f"Automated contemporaneous timeline covering {len(timeline)} vaulted camera event(s) (requires human verification):"
    ]
    for entry in timeline:
        p_txt = ", ".join(entry.get("persons") or []) or "no person IDs"
        c_n = len(entry.get("corroborations") or [])
        del_flag = " [PRESERVED AFTER REMOTE DELETION]" if entry.get("remote_status") == "deleted_remotely" else ""
        lines.append(
            f"- {entry['captured_utc']} | {entry['camera_name']} ({entry['room'] or 'unassigned'}){del_flag}: "
            f"{entry['scene_summary'] or entry['filename']} | Persons: {p_txt} | Linked evidence: {c_n}"
        )
    return "\n".join(lines)


def correlate_contemporaneous_evidence(
    vault: EufySafeVault,
    *,
    camera_id: str | None = None,
    photos_path: str | Path | None = None,
    persons_path: str | Path | None = None,
    transcript_path: str | Path | None = None,
    window_seconds: float = 300.0,
    persist_links: bool = True,
    use_local_llm: bool = True,
    llm_info: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Correlate Eufy events with contemporaneous photos, person IDs, and transcripts within `window_seconds`."""
    pol = load_policy(vault.state_dir)
    events = vault.list_events(camera_id=camera_id, limit=200)
    photos = load_photo_evidence(photos_path)
    persons = load_person_observations(persons_path)
    default_start = events[-1]["captured_utc"] if events else None
    segments = load_transcript_segments(transcript_path, default_start_utc=default_start)

    win = max(1.0, float(window_seconds))
    timeline: list[dict[str, Any]] = []
    redacted_payload: list[dict[str, Any]] = []
    total_links = 0

    for ev in sorted(events, key=lambda x: float(x.get("captured_epoch") or 0.0)):
        ev_ep = ev.get("captured_epoch") or _parse_utc_epoch(ev.get("captured_utc"))
        matches: list[dict[str, Any]] = []
        person_labels: list[str] = [
            p if isinstance(p, str) else str(p.get("name") or p.get("person_id") or "")
            for p in (ev.get("person_matches") or [])
        ]

        if ev_ep is not None:
            for ph in photos:
                if ph["epoch"] is not None and abs(ph["epoch"] - ev_ep) <= win:
                    delta = ph["epoch"] - ev_ep
                    summary = redact_text(ph["caption"], pol)
                    if persist_links:
                        vault.add_corroboration(
                            event_id=ev["event_id"],
                            evidence_kind="photo",
                            evidence_id=ph["evidence_id"],
                            captured_utc=ph["captured_utc"],
                            delta_seconds=delta,
                            confidence=1.0,
                            summary=summary,
                            sha256_ref=ph.get("sha256") or "",
                        )
                    matches.append({"kind": "photo", "id": ph["evidence_id"], "delta_seconds": round(delta, 2), "summary": summary, "sha256": ph.get("sha256") or ""})
                    total_links += 1

            for obs in persons:
                if obs["epoch"] is not None and abs(obs["epoch"] - ev_ep) <= win:
                    delta = obs["epoch"] - ev_ep
                    rname = redact_text(obs["name"], pol)
                    if rname not in person_labels:
                        person_labels.append(rname)
                    if persist_links:
                        vault.add_corroboration(
                            event_id=ev["event_id"],
                            evidence_kind="person_id",
                            evidence_id=obs["evidence_id"],
                            captured_utc=obs["captured_utc"],
                            delta_seconds=delta,
                            confidence=obs["confidence"],
                            summary=f"{rname} ({obs['source']})",
                        )
                    matches.append({"kind": "person_id", "id": obs["evidence_id"], "name": rname, "delta_seconds": round(delta, 2), "confidence": obs["confidence"]})
                    total_links += 1

            for seg in segments:
                if seg["epoch"] is not None and abs(seg["epoch"] - ev_ep) <= win:
                    delta = seg["epoch"] - ev_ep
                    r_speaker = redact_text(seg["speaker"], pol)
                    r_text = redact_text(seg["text"], pol)
                    if persist_links:
                        vault.add_corroboration(
                            event_id=ev["event_id"],
                            evidence_kind="transcript",
                            evidence_id=seg["evidence_id"],
                            captured_utc=seg["captured_utc"],
                            delta_seconds=delta,
                            confidence=1.0,
                            summary=f"{r_speaker}: {r_text}",
                        )
                    matches.append({"kind": "transcript", "id": seg["evidence_id"], "speaker": r_speaker, "delta_seconds": round(delta, 2), "text": r_text})
                    total_links += 1

        red_persons = [redact_text(p, pol) for p in person_labels if p]
        red_scene = redact_text(str(ev.get("scene_summary") or ""), pol)
        red_tx = redact_text(str(ev.get("transcript_text") or ""), pol)
        entry = {
            "event_id": ev["event_id"],
            "camera_id": ev["camera_id"],
            "camera_name": ev["camera_name"],
            "room": ev["room"],
            "filename": ev["filename"],
            "captured_utc": ev["captured_utc"],
            "sha256_original": ev["sha256_original"],
            "remote_status": ev["remote_status"],
            "vault_retained": bool(ev.get("vault_retained", True)),
            "persons": red_persons,
            "scene_summary": red_scene,
            "transcript_text": red_tx,
            "corroborations": matches,
        }
        timeline.append(entry)
        redacted_payload.append(entry)

    reasoning = (
        _reason_with_local_llm(redacted_payload, llm_info=llm_info)
        if use_local_llm
        else {"mode": "deterministic_only", "model": None, "narrative": _deterministic_summary(redacted_payload)}
    )
    return {
        "status": "ok",
        "window_seconds": win,
        "event_count": len(timeline),
        "total_corroborations": total_links,
        "reasoning": reasoning,
        "timeline": timeline,
    }
