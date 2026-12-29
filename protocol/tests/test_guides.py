"""The commands in the guides exist, with the flags that the guides give them."""

from __future__ import annotations

import re
import shlex
from pathlib import Path

import pytest

from timp import cli, indexer, keeper

PROTOCOL = Path(__file__).resolve().parents[1]
GUIDES = [*(PROTOCOL / "spec" / f"{name}.md" for name in ("MARKET", "LAUNCH", "INCIDENT", "INDEXER"))]
PARSED = {
    "timp": cli.build_parser,
    "python -m timp.keeper": keeper._build_arg_parser,
}


def _commands(path: Path) -> list[str]:
    """Commands in code blocks, and complete ones inside a sentence."""
    text = path.read_text("utf-8").replace("\\\n", " ")
    blocks = [line.strip() for line in text.splitlines() if re.match(r"(\s{4,}|)(\w+=\S+ )*(timp|python -m timp)[ .]", line)]
    inline = re.findall(r"`(timp [a-z][^`]*)`", text)
    return [re.sub(r"^(\w+=\S+ )+", "", c).split("  #")[0] for c in blocks] + inline


def test_every_command_in_the_guides_is_accepted(capsys: pytest.CaptureFixture[str]) -> None:
    seen, bad = 0, []
    for path in GUIDES:
        for command in _commands(path):
            start = next((name for name in PARSED if command.startswith(name + " ")), None)
            if start is None:
                continue
            words = ["1" if w in ("ID", "OLD_ID", "N") else w for w in shlex.split(command[len(start) :].split(" > ")[0])]
            seen += 1
            try:
                PARSED[start]().parse_args(words)
            except SystemExit:
                error = capsys.readouterr().err
                # A sentence can name a command without its arguments. A flag or command that does not exist is an error.
                if "are required" not in error and "expected one argument" not in error:
                    bad.append(f"{path.name}: {command}: {error.splitlines()[-1]}")
    assert seen > 40 and not bad, "\n".join(bad)


def test_flags_of_the_indexer_exist(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit):
        indexer.main(["--help"])
    known = set(re.findall(r"--[a-z-]+", capsys.readouterr().out))
    commands = [c for path in GUIDES for c in _commands(path) if c.startswith("python -m timp.indexer")]
    assert len(commands) >= 2
    assert not {flag for c in commands for flag in re.findall(r"--[a-z-]+", c)} - known


def test_links_between_the_guides_lead_somewhere() -> None:
    for path in GUIDES:
        for target in re.findall(r"\]\(([^)#]*(?:#[^)]*)?)\)", path.read_text("utf-8")):
            if target.startswith("http"):
                continue
            name, _, anchor = target.partition("#")
            other = (path.parent / name) if name else path
            assert other.is_file(), f"{path.name}: {target}"
            if anchor:
                heads = re.findall(r"^#+ (.+)$", other.read_text("utf-8"), re.MULTILINE)
                slugs = {re.sub(r"[^\w\- ]", "", h.lower()).replace(" ", "-") for h in heads}
                assert anchor in slugs, f"{path.name}: {target}"
