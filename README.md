# Roshi's Eufy & Camera Evidence MCP (`roshi-eufy-mcp`)

100% local, home-testable Eufy Security and multi-camera Safe Vault MCP featuring AES-256-GCM encrypted media storage, chained SHA-256 chain of custody, contemporaneous **Photo + Person-ID + Transcript** AI reasoning, and a verifiable forensic **Evidence Report Writer**.

- **Canonical Local HTTPS Dashboard:** `https://roshi.eufy.local/` (default port `8828`, registered on-demand with [Roshi Server Manager MCP](https://github.com/RIAEvangelist/roshi-server-manager-mcp))
- **GitHub Repository:** [RIAEvangelist/roshi-eufy-mcp](https://github.com/RIAEvangelist/roshi-eufy-mcp)
- **License:** [MIT](LICENSE)

## Key Capabilities

1. **Home-Testable Eufy & Multi-Camera Integrations:**
   - Instant `simulated_home` scenario generator (`seed_home_test_scenario`) with local camera frames, person observations, matching photos, and transcript turns so the complete pipeline is testable at home without specialized hardware.
   - Connects Eufy HomeBase/Indoor Cam RTSP streams (optional `ffmpeg`), local Eufy NAS/archive directories (`local_archive`), live `mysecurity.eufylife.com` web sessions via TWiN's Bridge (`eufy_web`), and read-only cross-vault import from sibling `roshi-google-cameras-mcp` (`google_cameras`).
2. **AES-256-GCM Safe Vault & Tamper-Evident Chain of Custody:**
   - Encrypts captured photos and video clips at rest using AES-256-GCM (`REUV1` binary header, 96-bit unique nonce, `media_id|sha256_original` AAD) with master key protection via Windows DPAPI or POSIX `0600` key envelope.
   - Records every capture, reconciliation, correlation, and report export in a SQLite WAL + FTS5 database paired with a linked SHA-256 `custody_events` ledger (`verify_custody_chain`).
   - Preserves vaulted evidence non-destructively when remote cloud events or microSD files disappear (`remote_status="deleted_remotely"`).
3. **Contemporaneous Photo, Person-ID & Transcript Reasoning:**
   - Matches Eufy camera events against contemporaneous photos (including EXIF / `roshi-google-photos-mcp` manifests), person detections (`roshi-face-id-mcp` / rosters), and transcripts (`turns.json`, `.srt`, `.vtt`, `.txt`, `roshi-transcription-mcp`, `roshi-ftr-mcp`, `roshi-recorder-mcp`) inside configurable time windows.
   - Applies CLI-lockable privacy redaction (`redact_text`) BEFORE calling any local LLM/VLM discovered through `roshi-model-manager-mcp`, failing closed to deterministic timeline synthesis when offline.
4. **Forensic Report Writer & Hardened Studio:**
   - Dry-run-first `export_evidence_report` generates `report.md`, `report.html`, optional `report.pdf`, and SHA-256 `manifest.json`, independently auditable via `verify_evidence_bundle`.
   - Hardened Studio dashboard (`421` untrusted `Host`, `403` `OPTIONS` PNA/untrusted Origin CSRF guard, `X-Content-Type-Options: nosniff`, `SAMEORIGIN`, `no-store`, LAN QR pairing, and opt-in Streamable HTTP `/mcp`).

## Quick Start

```bash
python bootstrap_mcp.py --cli doctor
python bootstrap_mcp.py --cli home-test
python bootstrap_mcp.py --cli correlate --window-seconds 300
python bootstrap_mcp.py --cli report --dry-run
```

## Documentation & Static Site

- Overview & Architecture: [site/index.html](site/index.html)
- Capabilities & Correlator: [site/capabilities.html](site/capabilities.html)
- Security & Custody Ledger: [site/security.html](site/security.html)
- Setup & Multi-Host Config: [site/setup.html](site/setup.html)
- Safety Rules: [rules/AGENTS.md](rules/AGENTS.md)
- Agent Skill: [skills/roshi-eufy-mcp/SKILL.md](skills/roshi-eufy-mcp/SKILL.md)
