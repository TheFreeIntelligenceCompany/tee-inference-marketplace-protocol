"""The documentation site builds, its links lead somewhere, and its commands exist."""

from __future__ import annotations

import re
import shlex
import subprocess
import sys
from pathlib import Path

import pytest
from test_guides import PARSED

WEBSITE = Path(__file__).resolve().parents[1] / "website"
# Outside the documentation: served by the site, or written by others.
EXTERNAL = {"../index.html", "../market.html", "../policy.json", "../market.json", "../img/typo-session.png",
            "../style.css", "../docs.css", "../docs.js", "../logo.svg"}


@pytest.fixture(scope="module")
def pages(tmp_path_factory: pytest.TempPathFactory) -> dict[str, str]:
    out = tmp_path_factory.mktemp("docs")
    subprocess.run([sys.executable, str(WEBSITE / "build.py"), str(out)], check=True)
    return {p.name: p.read_text("utf-8") for p in out.glob("*.html")}


def test_every_source_is_a_page_and_every_link_resolves(pages: dict[str, str]) -> None:
    assert set(pages) == {p.stem + ".html" for p in (WEBSITE / "docs-src").glob("*.md")}
    for name, text in pages.items():
        for target in re.findall(r'(?:href|src)="([^"]*)"', text):
            if target.startswith("https://"):
                continue
            if target in EXTERNAL:
                # market.json is written by the indexer.
                assert target == "../market.json" or (WEBSITE / target.removeprefix("../")).is_file(), target
                continue
            other, _, anchor = target.partition("#")
            assert (other or name) in pages, f"{name}: {target}"
            assert not anchor or f'id="{anchor}"' in pages[other or name], f"{name}: {target}"


def test_each_page_has_one_h1_the_csp_and_ordered_headings(pages: dict[str, str]) -> None:
    csp = re.search(r'<meta http-equiv="Content-Security-Policy"[^>]*>', (WEBSITE / "index.html").read_text("utf-8"))[0]
    for name, text in pages.items():
        levels = [int(n) for n in re.findall(r"<h([1-6])", text)]
        assert levels.count(1) == 1 and levels[0] == 1, name
        assert all(b - a <= 1 for a, b in zip(levels, levels[1:])), name
        assert csp in text, name
        assert not re.search(r"<style|<script(?![^>]*src=)| style=| on[a-z]+=", text), name


def _commands(text: str) -> list[tuple[str, bool]]:
    """Each command, and whether it is in a code block. A block is copied as it is, so it must be complete."""
    text = text.replace("\\\n", " ")
    blocks = re.findall(r"^```\n(.*?)^```", text, re.MULTILINE | re.DOTALL)
    found = [(c.strip(), True) for block in blocks for line in block.split("\n") for c in line.split("&&")]
    found += [(c, False) for c in re.findall(r"`(timp [a-z][^`\n]*)`", text)]
    return [(re.sub(r"^(\w+=\S+ )+", "", c), block) for c, block in found]


def _error(command: str, in_block: bool, capsys: pytest.CaptureFixture[str]) -> str | None:
    start = next((s for s in PARSED if command.startswith(s + " ")), None)
    if start is None:
        return None
    words = ["1" if w in ("ID", "N") else w for w in shlex.split(command[len(start):].split(" > ")[0])]
    try:
        PARSED[start]().parse_args(words)
    except SystemExit:
        error = capsys.readouterr().err
        # A sentence can name a command without its arguments. A flag or command that does not exist is an error.
        if in_block or ("are required" not in error and "expected one argument" not in error):
            return f"{command}: {error.splitlines()[-1]}"
    return None


def test_every_command_is_accepted(capsys: pytest.CaptureFixture[str]) -> None:
    seen, bad = 0, []
    for path in sorted((WEBSITE / "docs-src").glob("*.md")):
        for command, in_block in _commands(path.read_text("utf-8")):
            seen += command.startswith(tuple(s + " " for s in PARSED))
            if error := _error(command, in_block, capsys):
                bad.append(f"{path.name}: {error}")
    assert seen > 60 and not bad, "\n".join(bad)
    assert _error("timp market drain", True, capsys) and not _error("timp market drain", False, capsys)
