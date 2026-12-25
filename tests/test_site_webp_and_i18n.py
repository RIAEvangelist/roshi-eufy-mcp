"""Static site WAI-ARIA, WebP integrity, 10-locale i18n, and README hygiene checks."""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def test_site_pages_webp_headers_and_10_locale_i18n() -> None:
    site = ROOT / "site"
    html_files = sorted(site.glob("*.html"))
    assert {p.name for p in html_files} == {"index.html", "capabilities.html", "security.html", "setup.html"}

    for hp in html_files:
        txt = hp.read_text(encoding="utf-8")
        assert "\u2014" not in txt
        assert '<main id="mainContent"' in txt
        assert 'role="main"' in txt
        assert 'id="langSelect"' in txt
        for m in re.finditer(r'(?:src|href)=["\']([^"\']+)["\']', txt):
            ref = m.group(1)
            if ref.startswith(("#", "http://", "https://")):
                continue
            target = (hp.parent / ref).resolve()
            assert target.is_file(), f"Broken site link {ref} in {hp.name}"

    i18n_txt = (site / "i18n.js").read_text(encoding="utf-8")
    for loc in ("en", "es", "fr", "de", "pt", "zh-Hans", "ja", "ko", "hi", "ar"):
        assert f'"{loc}"' in i18n_txt or f"{loc}:" in i18n_txt

    for asset_dir in (ROOT / "assets", site / "assets"):
        webps = list(asset_dir.glob("*.webp"))
        assert len(webps) >= 2
        for wp in webps:
            hdr = wp.read_bytes()[:12]
            assert hdr[:4] == b"RIFF" and hdr[8:12] == b"WEBP", f"Invalid WebP header: {wp}"


def test_readme_relative_links_valid() -> None:
    readme = ROOT / "README.md"
    txt = readme.read_text(encoding="utf-8")
    for m in re.finditer(r"\[[^\]]+\]\(([^)]+)\)", txt):
        link = m.group(1)
        if link.startswith(("http://", "https://", "#")):
            continue
        assert (ROOT / link).exists(), f"Broken README link: {link}"
