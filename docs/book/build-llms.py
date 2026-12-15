#!/usr/bin/env python3
"""Write llms.txt and llms-full.txt into the built site.

Usage: build-llms.py <book-dir> <site-url>

Reads src/SUMMARY.md for the pages and their order, context7.json for the
rules, and <book-dir>/markdown for each page with its includes resolved.
Each page carries its llms.txt line as <!-- llms: ... -->.
llms.txt has one line per page; llms-full.txt is llms.txt followed by every
page. Standard library only.
"""

import json
import pathlib
import re
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent.parent
LINK = re.compile(r"\[([^\]]+)\]\(([^)]+\.md)\)")


def pages():
    """(title, path, section) for every page in SUMMARY.md, in order."""
    section = "Docs"
    out = []
    for line in (HERE / "src" / "SUMMARY.md").read_text(encoding="utf-8").splitlines():
        if line.startswith("# ") and line != "# Summary":
            section = line[2:].strip()
        for title, path in LINK.findall(line):
            out.append((title, path, section))
    return out


DESCRIPTION = re.compile(r"<!-- llms: (.+?) -->")


def description(path):
    """The one-line description each page carries in an llms comment."""
    match = DESCRIPTION.search((HERE / "src" / path).read_text(encoding="utf-8"))
    if not match:
        sys.exit(f"error: src/{path} has no <!-- llms: ... --> line")
    return match.group(1)


def main():
    book = pathlib.Path(sys.argv[1]).resolve()
    site = sys.argv[2].rstrip("/")
    config = json.loads((ROOT / "context7.json").read_text(encoding="utf-8"))
    lines = [
        "# tamperlog",
        "",
        f"> {config['description']}",
        "",
        "## Rules",
        "",
        *[f"- {rule}" for rule in config["rules"]],
    ]
    section = None
    bodies = []
    for title, path, sect in pages():
        body = (book / "markdown" / path).read_text(encoding="utf-8")
        if sect != section:
            lines += ["", f"## {sect}", ""]
            section = sect
        url = f"{site}/{path[:-3]}.html"
        lines.append(f"- [{title}]({url}): {description(path)}")
        body = DESCRIPTION.sub("", body).strip()
        bodies.append(f"\n\n---\n\nSource: {url}\n\n{body}\n")
    index = "\n".join(lines) + "\n"
    (book / "html" / "llms.txt").write_text(index, encoding="utf-8")
    (book / "html" / "llms-full.txt").write_text(index + "".join(bodies), encoding="utf-8")
    print(f"llms.txt: {len(pages())} pages")


if __name__ == "__main__":
    main()
