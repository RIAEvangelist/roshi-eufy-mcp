---
name: roshi-eufy-mcp
description: >-
  100% local, home-testable Eufy Security and camera evidence Safe Vault MCP with
  AES-256-GCM encryption, chained SHA-256 custody ledger, sibling camera/photo/person-ID/transcript
  contemporaneous AI reasoning, and forensic SHA-256 evidence report writer (https://roshi.eufy.local/).
  Use when connecting or simulating Eufy cameras, archiving RTSP/HomeBase/local camera clips,
  reconciling remotely deleted clips, correlating camera events with contemporaneous photos,
  person IDs, and transcripts, or exporting verified SHA-256 evidence reports.
---

# Roshi's Eufy & Camera Evidence MCP

1. **Doctor & Hosting Check**: Start with `eufy_doctor()` or `manage_hosting(action="status")` to verify isolated OS vault health and canonical `https://roshi.eufy.local/` binding.
2. **Home-Testable Simulation & Real Camera Connectors**:
   - Use `seed_home_test_scenario()` (or `connect_camera(source_type="simulated_home")`) for immediate home/CI end-to-end testing with realistic frames, person detections, matching photos, and transcript turns.
   - Connect live sources with `connect_camera(source_type="rtsp"|"local_archive"|"eufy_web"|"google_cameras")`.
3. **Contemporaneous Multi-Modal Correlation**:
   - Call `correlate_contemporaneous_evidence(...)` to match Eufy events against contemporaneous photos, person IDs, and transcripts within a configurable `window_seconds`.
   - Privacy redaction (`redact_text`) always executes before any local LLM/VLM call through `roshi-model-manager-mcp`; when offline, it fails closed to deterministic timeline correlation without fabricated claims.
4. **Forensic Report Writer & Custody Audit**:
   - Preview exports first (`export_evidence_report(..., dry_run=True)`), then finalize (`dry_run=False, confirm=True`) to generate `report.md`, `report.html`, optional `report.pdf`, and SHA-256 `manifest.json` verifiable offline via `verify_evidence_bundle()`.
