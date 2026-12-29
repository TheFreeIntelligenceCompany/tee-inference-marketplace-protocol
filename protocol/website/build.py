#!/usr/bin/env python3
"""Build the documentation into `website/docs/` from `website/docs-src/*.md` (standard library only).

    python3 protocol/website/build.py [OUTPUT_DIR]

The pages link to ../style.css, ../docs.css, ../docs.js and ../logo.svg, so serve `website/`.
"""

from __future__ import annotations

import html
import re
import sys
from pathlib import Path

SITE = Path(__file__).resolve().parent
SOURCES = SITE / "docs-src"
GITHUB = "https://github.com/TheFreeIntelligenceCompany/tee-inference-marketplace-protocol"
# Sidebar: groups of (file name without extension, title).
NAV = [
    ("Start", [("index", "What it is"), ("quickstart", "Ask your first question"), ("typo", "Code with Typo")]),
    ("Buy", [("api", "Use it from any program"), ("payments", "Deposits, prices and refunds"), ("checks", "What gets checked")]),
    ("Sell", [("sell", "List a machine"), ("phala", "Rent a GPU on Phala"), ("keeper", "Get paid: the keeper"),
              ("operate", "Change, move or leave")]),
    ("Reference", [("commands", "Commands and settings"), ("problems", "When something goes wrong")]),
]
BLOCK = re.compile(r"^(```|#{1,3} |\||- |\d+\. |!\[)")


def inline(text: str) -> str:
    codes: list[str] = []

    def stash(match: re.Match[str]) -> str:
        codes.append(f"<code>{html.escape(match.group(1))}</code>")
        return f"\x00{len(codes) - 1}\x00"

    text = html.escape(re.sub(r"`([^`]+)`", stash, text), quote=False)
    text = re.sub(r"\[([^\]]+)\]\(([^)\s\"]+)\)", r'<a href="\2">\1</a>', text)
    text = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", text)
    return re.sub(r"\x00(\d+)\x00", lambda m: codes[int(m.group(1))], text)


def slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")


def table(rows: list[list[str]]) -> str:
    # The labels and roles let style.css stack the rows on a narrow screen.
    head = "".join(f'<th role="columnheader" scope="col">{inline(c)}</th>' for c in rows[0])
    body = "".join(
        '<tr role="row">' + "".join(
            f'<td role="cell" data-label="{html.escape(label.replace("`", ""))}">{inline(c)}</td>'
            for label, c in zip(rows[0], row)) + "</tr>"
        for row in rows[2:])
    return (f'<table role="table"><thead role="rowgroup"><tr role="row">{head}</tr></thead>'
            f'<tbody role="rowgroup">{body}</tbody></table>')


def markdown(source: str) -> str:
    """Convert the small Markdown subset that the pages use."""
    lines, out, i = source.split("\n"), [], 0
    while i < len(lines):
        line = lines[i]
        if line.startswith("```"):
            end = lines.index("```", i + 1)
            code = html.escape("\n".join(lines[i + 1:end]))
            out.append(f"<pre><code>{code}</code></pre>")
            i = end + 1
        elif m := re.match(r"^(#{1,3}) (.*)", line):
            level, text = len(m.group(1)), m.group(2)
            out.append(f'<h{level} id="{slug(text)}">{inline(text)}</h{level}>')
            i += 1
        elif m := re.match(r"^!\[([^\]]*)\]\(([^)\s]+)\)$", line):
            out.append(f'<figure><img src="{m.group(2)}" alt="{html.escape(m.group(1))}"></figure>')
            i += 1
        elif line.startswith("|"):
            rows = []
            while i < len(lines) and lines[i].startswith("|"):
                cells = re.split(r"(?<!\\)\|", lines[i].strip()[1:-1])
                rows.append([c.strip().replace("\\|", "|") for c in cells])
                i += 1
            out.append(table(rows))
        elif m := re.match(r"^(- |\d+\. )", line):
            tag, marker = ("ul", r"^- ") if line.startswith("- ") else ("ol", r"^\d+\. ")
            # A list that goes on after a code block keeps its numbers.
            first = 1 if tag == "ul" else int(line.split(".")[0])
            start = "" if first == 1 else f' start="{first}"'
            items = []
            while i < len(lines) and re.match(marker, lines[i]):
                item = re.sub(marker, "", lines[i])
                i += 1
                while i < len(lines) and lines[i].startswith("  "):
                    item += " " + lines[i].strip()
                    i += 1
                items.append(f"<li>{inline(item)}</li>")
            out.append(f'<{tag} class="plain"{start}>{"".join(items)}</{tag}>')
        elif not line.strip():
            i += 1
        else:
            paragraph = [line]
            i += 1
            while i < len(lines) and lines[i].strip() and not BLOCK.match(lines[i]):
                paragraph.append(lines[i])
                i += 1
            out.append(f"<p>{inline(' '.join(paragraph))}</p>")
    return "\n".join(out)


def sidebar(current: str) -> str:
    groups = []
    for heading, entries in NAV:
        here = ' aria-current="page"'
        links = "".join(
            f'<li><a href="{name}.html"{here if name == current else ""}>{title}</a></li>' for name, title in entries)
        groups.append(f"<p>{heading}</p><ul>{links}</ul>")
    return "".join(groups)


def page(csp: str, name: str, title: str, article: str, previous, following) -> str:
    headings = re.findall(r'<h2 id="([^"]+)">(.*?)</h2>', article)
    toc = ""
    if headings:
        items = "".join(f'<li><a href="#{i}">{text}</a></li>' for i, text in headings)
        toc = f'<nav class="toc" aria-label="On this page"><p>On this page</p><ul>{items}</ul></nav>'
    turn = "".join(
        f'<a class="{kind}" href="{other[0]}.html"><span>{kind.title()}</span>{other[1]}</a>'
        for kind, other in (("previous", previous), ("next", following)) if other)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  {csp}
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="color-scheme" content="light dark">
  <meta name="referrer" content="no-referrer">
  <title>{title} · Freepi Inference Market docs</title>
  <link rel="icon" type="image/svg+xml" href="../logo.svg">
  <link rel="stylesheet" href="../style.css">
  <link rel="stylesheet" href="../docs.css">
  <script src="../docs.js" defer></script>
</head>
<body>
  <a class="skip" href="#main">Skip to content</a>
  <div class="wrap docs">
    <header class="bar">
      <a class="brand" href="../index.html"><img src="../logo.svg" alt="" width="28" height="28"><span>Freepi</span><span class="prod">Inference Market</span></a>
      <nav aria-label="Site">
        <a href="../index.html">Home</a>
        <a href="../market.html">Market</a>
        <a href="index.html" aria-current="true">Docs</a>
        <a href="{GITHUB}" rel="noopener noreferrer">GitHub</a>
      </nav>
    </header>
    <div class="layout">
      <details class="side" open><summary>All pages</summary><nav aria-label="Documentation">{sidebar(name)}</nav></details>
      <main id="main" tabindex="-1">
        <article>
{article}
        </article>
        <nav class="turn" aria-label="Previous and next page">{turn}</nav>
      </main>
      {toc}
    </div>
  </div>
</body>
</html>
"""


def build(out: Path) -> None:
    # The same policy as the home page, so that there is one place to change it.
    csp = re.search(r'<meta http-equiv="Content-Security-Policy"[^>]*>', (SITE / "index.html").read_text("utf-8"))[0]
    out.mkdir(parents=True, exist_ok=True)
    order = [entry for _, entries in NAV for entry in entries]
    for number, (name, title) in enumerate(order):
        article = markdown((SOURCES / f"{name}.md").read_text("utf-8"))
        previous = order[number - 1] if number else None
        following = order[number + 1] if number + 1 < len(order) else None
        (out / f"{name}.html").write_text(page(csp, name, title, article, previous, following), "utf-8")


if __name__ == "__main__":
    target = Path(sys.argv[1]) if len(sys.argv) > 1 else SITE / "docs"
    build(target)
    print(f"built {target}")
