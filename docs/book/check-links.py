#!/usr/bin/env python3
"""Check the built book for broken internal links.

Usage: check-links.py <html-output-dir> <site-url>

Uses only the Python standard library. Fails if:
- an internal href or src in any HTML page points to a missing file or anchor,
- a link in llms.txt under <site-url> points to a file that was not built,
- a page loads a script, stylesheet or font from another host,
- a page still contains an unresolved {{#include}} directive.
"""

import pathlib
import re
import sys
from html.parser import HTMLParser
from urllib.parse import unquote, urlsplit


class Page(HTMLParser):
    def __init__(self):
        super().__init__()
        self.ids = set()
        self.links = []
        self.remote_assets = []

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if attrs.get("id"):
            self.ids.add(attrs["id"])
        if tag == "a" and attrs.get("name"):
            self.ids.add(attrs["name"])
        for key in ("href", "src"):
            value = attrs.get(key)
            if not value:
                continue
            if urlsplit(value).scheme or value.startswith("//"):
                if tag in ("script", "link", "iframe"):
                    self.remote_assets.append(value)
            else:
                self.links.append(value)


def main():
    root = pathlib.Path(sys.argv[1]).resolve()
    site = sys.argv[2].rstrip("/") + "/"
    pages = {}
    errors = []

    for path in sorted(root.rglob("*.html")):
        text = path.read_text(encoding="utf-8")
        page = Page()
        page.feed(text)
        pages[path] = page
        if "{{#" in text:
            errors.append(f"{path.relative_to(root)}: unresolved include directive")
        for url in page.remote_assets:
            errors.append(f"{path.relative_to(root)}: remote asset {url}")

    checked = 0
    for path, page in pages.items():
        for link in page.links:
            parts = urlsplit(link)
            target = path
            if parts.path:
                base = root if parts.path.startswith("/") else path.parent
                target = (base / unquote(parts.path).lstrip("/")).resolve()
                if target.is_dir():
                    target = target / "index.html"
            checked += 1
            if not target.is_file():
                errors.append(f"{path.relative_to(root)}: missing file {link}")
            elif parts.fragment and target in pages:
                if unquote(parts.fragment) not in pages[target].ids:
                    errors.append(f"{path.relative_to(root)}: missing anchor {link}")

    for css in sorted(root.rglob("*.css")):
        for url in re.findall(r"url\(\s*['\"]?(?:https?:)?//[^)]*\)", css.read_text(encoding="utf-8")):
            errors.append(f"{css.relative_to(root)}: remote asset {url}")

    llms = root / "llms.txt"
    llms_links = re.findall(r"\]\((\S+?)\)", llms.read_text(encoding="utf-8"))
    if not llms_links:
        errors.append("llms.txt: no links found")
    for url in llms_links:
        checked += 1
        if not url.startswith(site):
            errors.append(f"llms.txt: link outside {site}: {url}")
        elif not (root / unquote(urlsplit(url).path).lstrip("/")).is_file():
            errors.append(f"llms.txt: missing file {url}")

    for error in errors:
        print(f"error: {error}")
    print(f"{len(pages)} pages, {checked} internal links checked, {len(errors)} errors")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
