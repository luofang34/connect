#!/usr/bin/env python3
"""Build and validate the bilingual Sokoly Connect User Manual (EN + UKR).

Uses only the Python 3 standard library plus `mdbook` on PATH.
Outputs combined static site to `docs/manual/dist/`.
"""

from __future__ import annotations

import html.parser
import pathlib
import re
import shutil
import subprocess
import sys
import urllib.parse

MANUAL_ROOT = pathlib.Path(__file__).resolve().parent
LANGS = ("en", "uk")
DIST_DIR = MANUAL_ROOT / "dist"

MD_LINK_RE = re.compile(r"!?\[[^\]]*\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")
SUMMARY_LINK_RE = re.compile(r"^\s*[-*+]\s+\[[^\]]+\]\(([^)]+)\)", re.MULTILINE)
FENCED_CODE_RE = re.compile(r"```.*?```", re.DOTALL)
MIN_CHAPTER_BYTES = 400


class _HrefParser(html.parser.HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.refs: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = dict(attrs)
        if tag in ("a", "link"):
            href = attr_map.get("href")
            if href:
                self.refs.append(href)
        elif tag in ("script", "img"):
            src = attr_map.get("src")
            if src:
                self.refs.append(src)


def is_external(target: str) -> bool:
    return (
        target.startswith("#")
        or target.startswith("http://")
        or target.startswith("https://")
        or target.startswith("mailto:")
        or target.startswith("data:")
        or target.startswith("javascript:")
        or target.startswith("//")
    )


def strip_query_and_fragment(target: str) -> str:
    parsed = urllib.parse.urlsplit(target)
    return urllib.parse.unquote(parsed.path)


def check_theme_parity() -> list[str]:
    errors: list[str] = []
    for asset in ("lang-switch.css", "lang-switch.js"):
        en_path = MANUAL_ROOT / "en" / "theme" / asset
        uk_path = MANUAL_ROOT / "uk" / "theme" / asset
        if not en_path.is_file() or not uk_path.is_file():
            errors.append(f"Missing shared theme asset: {asset}")
        elif en_path.read_bytes() != uk_path.read_bytes():
            errors.append(f"Theme asset mismatch between en/ and uk/: {asset}")
    return errors


def parse_summary(lang: str) -> list[str]:
    summary_path = MANUAL_ROOT / lang / "src" / "SUMMARY.md"
    if not summary_path.is_file():
        raise FileNotFoundError(f"Missing {summary_path}")
    return SUMMARY_LINK_RE.findall(summary_path.read_text(encoding="utf-8"))


def check_markdown_parity_and_links() -> tuple[list[str], int]:
    errors: list[str] = []
    summaries = {lang: parse_summary(lang) for lang in LANGS}

    if summaries["en"] != summaries["uk"]:
        errors.append(
            f"SUMMARY.md chapter parity mismatch: en={summaries['en']} vs uk={summaries['uk']}"
        )

    md_sets: dict[str, set[str]] = {}
    for lang in LANGS:
        src_dir = MANUAL_ROOT / lang / "src"
        files = {
            str(p.relative_to(src_dir)).replace("\\", "/")
            for p in src_dir.rglob("*.md")
        }
        md_sets[lang] = files

        for rel in sorted(files):
            if rel == "SUMMARY.md":
                continue
            path = src_dir / rel
            size = path.stat().st_size
            if size < MIN_CHAPTER_BYTES:
                errors.append(f"Chapter appears incomplete/stub ({size} bytes): {lang}/src/{rel}")
            text = path.read_text(encoding="utf-8")
            if re.search(r"\b(TBD|TODO|FIXME|PLACEHOLDER)\b", text):
                errors.append(f"Unresolved placeholder marker in {lang}/src/{rel}")

            stripped = FENCED_CODE_RE.sub("", text)
            for match in MD_LINK_RE.finditer(stripped):
                target = match.group(1)
                if is_external(target):
                    continue
                rel_path = strip_query_and_fragment(target)
                if not rel_path:
                    continue
                resolved = (path.parent / rel_path).resolve()
                if not resolved.exists():
                    errors.append(f"Broken markdown link in {lang}/src/{rel}: {target}")

    en_only = sorted(md_sets["en"] - md_sets["uk"])
    uk_only = sorted(md_sets["uk"] - md_sets["en"])
    if en_only:
        errors.append(f"Markdown files only in en/src/: {en_only}")
    if uk_only:
        errors.append(f"Markdown files only in uk/src/: {uk_only}")

    chapter_count = len([c for c in summaries["en"] if c.endswith(".md")])
    return errors, chapter_count


def run_mdbook_build(lang: str) -> None:
    book_dir = MANUAL_ROOT / lang
    proc = subprocess.run(
        ["mdbook", "build", str(book_dir)],
        check=False,
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        sys.stderr.write(proc.stdout)
        sys.stderr.write(proc.stderr)
        raise SystemExit(f"mdbook build failed for '{lang}' (exit {proc.returncode})")
    if proc.stdout.strip():
        print(f"[{lang}] {proc.stdout.strip()}")
    if proc.stderr.strip():
        print(f"[{lang}] {proc.stderr.strip()}")


def assemble_dist() -> None:
    if DIST_DIR.exists():
        shutil.rmtree(DIST_DIR)
    DIST_DIR.mkdir(parents=True)
    shutil.copy2(MANUAL_ROOT / "index.html", DIST_DIR / "index.html")
    for lang in LANGS:
        src = MANUAL_ROOT / lang / "book"
        if not src.is_dir():
            raise SystemExit(f"Expected mdbook output directory missing: {src}")
        shutil.copytree(src, DIST_DIR / lang)


def check_html_links() -> tuple[list[str], int]:
    errors: list[str] = []
    checked = 0
    for html_file in sorted(DIST_DIR.rglob("*.html")):
        if html_file.name == "toc.html":
            continue
        parser = _HrefParser()
        parser.feed(html_file.read_text(encoding="utf-8", errors="replace"))
        checked += 1
        for ref in parser.refs:
            if is_external(ref):
                continue
            rel_path = strip_query_and_fragment(ref)
            if not rel_path:
                continue
            if rel_path.startswith("/"):
                resolved = (DIST_DIR / rel_path.lstrip("/")).resolve()
            else:
                resolved = (html_file.parent / rel_path).resolve()
            if resolved.is_dir():
                resolved = resolved / "index.html"
            if not resolved.exists():
                rel_src = html_file.relative_to(DIST_DIR)
                errors.append(f"Broken HTML link in dist/{rel_src}: {ref}")

    # Verify cross-language page parity in built HTML
    en_pages = {p.name for p in (DIST_DIR / "en").glob("*.html")}
    uk_pages = {p.name for p in (DIST_DIR / "uk").glob("*.html")}
    if en_pages != uk_pages:
        errors.append(
            f"Built HTML page mismatch: en_only={sorted(en_pages - uk_pages)}, uk_only={sorted(uk_pages - en_pages)}"
        )

    return errors, checked


def main() -> int:
    mdbook_bin = shutil.which("mdbook")
    if not mdbook_bin:
        print("ERROR: mdbook not found on PATH", file=sys.stderr)
        return 1
    version = subprocess.check_output([mdbook_bin, "--version"], text=True).strip()
    print(f"Using {version}")

    errors: list[str] = []
    errors.extend(check_theme_parity())
    md_errors, chapter_count = check_markdown_parity_and_links()
    errors.extend(md_errors)
    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1

    for lang in LANGS:
        run_mdbook_build(lang)

    assemble_dist()
    html_errors, html_count = check_html_links()
    if html_errors:
        for err in html_errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1

    print(
        f"PASS: built EN + UKR manuals -> {DIST_DIR.relative_to(MANUAL_ROOT)}/ | "
        f"chapters_per_lang={chapter_count} | parity=100% | "
        f"html_pages_checked={html_count} | broken_links=0"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
