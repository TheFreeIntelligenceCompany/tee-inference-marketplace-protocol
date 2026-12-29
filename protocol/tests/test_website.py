"""The market website in a real browser, with files that the indexer code writes. See spec/INDEXER.md.

Chrome loads the page, runs its script and prints the resulting DOM. No browser library is needed.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from functools import partial
from html.parser import HTMLParser
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import inspect
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import threading
import time
from typing import Any

import pytest

from timp import indexer, provider
from timp.market import model_key

WEBSITE = Path(__file__).resolve().parents[1] / "website"
MODEL = "example/model-1"
GOOD, OTHER = "0x" + "Ab" * 20, "0x" + "cD" * 20
EVIL = "<img src=x onerror=\"document.title='owned'\"><script>document.title='owned'</script>"
EVIL_NAME = f"{EVIL}`touch /tmp/owned`"
JS_URL = "javascript:document.title='owned'"
DAY = 86_400


def _browser() -> str | None:
    names = ("google-chrome", "chromium", "chromium-browser", "/opt/pw-browsers/chromium")
    return next(filter(None, map(shutil.which, names)), None)


@pytest.fixture
def document(tmp_path: Path) -> dict[str, Any]:
    """What the indexer publishes after a short history. The fee and bond do not divide evenly."""
    now = int(time.time()) - 600
    db = indexer.open_db(tmp_path / "market.db")
    meta = {
        "chain_id": 8453, "block": 1234, "block_time": now, "market": "0x" + "11" * 20, "contract": "0x" + "22" * 20,
        "min_bond": 25_000_001, "listing_fee_bps": 150, "answer_fee_bps": 100,
    }  # fmt: skip
    db.executemany("INSERT INTO meta VALUES(?,?)", meta.items())
    index = 0

    def event(ts: int, name: str, **args: Any) -> None:
        nonlocal index
        index += 1
        indexer.apply(db, name, args, "0xt", index, index, ts)

    def listing(number: int, provider: str, model: str, url: bytes, rates: list[int], paid_until: int) -> None:
        event(now - 3 * DAY, "Listed", id=number, provider=provider, model=model_key(model), bond=100_000_000)
        event(now - 3 * DAY, "Updated", id=number, rates=rates, url=url)
        event(now - 3 * DAY, "Renewed", id=number, paidUntil=paid_until, fee=1_500_000)

    def answer(ts: int, buyer: str, provider: str, amount: int) -> None:
        channel = job = (index + 1).to_bytes(32, "big")
        event(ts, "Funded", channel=channel, buyer=buyer, provider=provider, deposited=amount)
        event(ts, "Delivered", channel=channel, job=job, packageHash=job, amount=amount)
        event(ts, "Fee", channel=channel, job=job, amount=amount // 100)

    listing(1, GOOD, MODEL, b"https://good.example:8788", [300_000, 60_000, 1_200_000, 1_200_000], now + 27 * DAY)
    listing(2, OTHER, MODEL, b"https://other.example", [200_000, 70_000, 800_000, 900_000], now + 2 * DAY)
    listing(3, GOOD, MODEL, EVIL.encode(), [1, 1, 1, 1], now - DAY)
    listing(4, OTHER, EVIL_NAME, b"https://evil.example", [5, 5, 5, 5], now + DAY)
    answer(now - 2 * DAY, "0xB1", GOOD, 1_000_000)
    answer(now, "0xB1", GOOD, 234_567)
    answer(now, "0xB2", OTHER, 5_000_000)
    out = indexer.snapshot(db, [MODEL, EVIL_NAME])
    db.close()
    return out


class Page(HTMLParser):
    """The elements with their attributes, and the text of each element that has an `id`."""

    def __init__(self, html: str) -> None:
        super().__init__()
        self.html = html
        self.elements: list[tuple[str, dict[str, str | None]]] = []
        self.texts: dict[str, str] = {}
        self._open: list[tuple[str, str | None]] = []
        self.feed(html)

    def handle_starttag(self, tag: str, attrs: Any) -> None:
        found = dict(attrs)
        self.elements.append((tag, found))
        if tag not in ("meta", "link", "img", "input", "br"):
            self._open.append((tag, found.get("id")))

    def handle_endtag(self, tag: str) -> None:
        while self._open and self._open.pop()[0] != tag:
            pass

    def handle_data(self, data: str) -> None:
        for _, name in self._open:
            if name:
                self.texts[name] = self.texts.get(name, "") + data + "|"

    def state(self) -> str | None:
        return next(a.get("data-state") for t, a in self.elements if t == "body")


@pytest.fixture
def visit(tmp_path: Path) -> Iterator[Callable[..., Page]]:
    browser = _browser()
    if browser is None:
        assert not os.environ.get("CI"), "the website tests need Chrome"
        pytest.skip("Chrome is not installed")
    site = tmp_path / "site"
    shutil.copytree(WEBSITE, site, ignore=shutil.ignore_patterns("market.json"))

    class Handler(SimpleHTTPRequestHandler):
        def log_message(self, *_: Any) -> None:
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), partial(Handler, directory=str(site)))
    threading.Thread(target=server.serve_forever, daemon=True).start()

    index = (site / "market.html").read_text("utf-8")

    def open_page(content: Any, fragment: str = "", script: str = "", milliseconds: int = 5000, name: str = "market.html") -> Page:
        # What a person types: a script of the site, so that the page's policy lets it run.
        (site / "test-input.js").write_text(script, "utf-8")
        added = '<script src="test-input.js" defer></script></head>' if script else "</head>"
        (site / "market.html").write_text(index.replace("</head>", added), "utf-8")
        target = site / "market.json"
        target.unlink(missing_ok=True)
        if content is not None:
            target.write_text(content if isinstance(content, str) else json.dumps(content), "utf-8")
        # A new profile each time: files that change within a second look unchanged to the cache.
        profile = tempfile.mkdtemp(dir=tmp_path)
        result = subprocess.run(
            [browser, "--headless", "--no-sandbox", "--disable-gpu", f"--user-data-dir={profile}",
             f"--virtual-time-budget={milliseconds}", "--dump-dom", f"http://127.0.0.1:{server.server_address[1]}/{name}{fragment}"],
            capture_output=True, text=True, timeout=60, check=True,
        )  # fmt: skip
        return Page(result.stdout)

    yield open_page
    server.shutdown()
    server.server_close()


OWN = {"index.html", "policy.json", *(f"docs/{n}.html" for n in ("index", "quickstart", "sell", "phala", "keeper", "operate"))}


def test_hostile_text_stays_text(document: dict[str, Any], visit: Callable[..., Page]) -> None:
    # The indexer already drops such an address. The page must not depend on that.
    assert document["listings"][2]["url"] is None
    document["listings"][1]["url"] = JS_URL
    document["listings"][2]["url"] = EVIL
    document["listings"][2]["model"] = EVIL
    document["listings"].append({**document["listings"][0], "id": 5, "provider": EVIL})
    page = visit(document, f"#provider={GOOD}")
    assert page.state() == "ready"
    for section in ("models", "offers", "one-list"):
        assert EVIL in page.texts[section]
    assert JS_URL in page.texts["offers"]

    assert "<title>Freepi · Inference market</title>" in page.html
    assert [a.get("src") for t, a in page.elements if t == "script"] == ["app.js"]
    assert [a.get("src") for t, a in page.elements if t == "img"] == ["logo.svg"]
    assert not {t for t, _ in page.elements} & {"iframe", "object", "embed", "base"}
    assert not [name for _, a in page.elements for name in a if name.startswith("on")]
    links = [a["href"] or "" for t, a in page.elements if t == "a"]
    assert all(link.startswith(("#", "https://github.com/TheFreeIntelligenceCompany/")) or link in OWN for link in links)
    # A name with shell characters never gets into a command that people copy.
    assert not [a for t, a in page.elements if t == "option" and a["value"] != MODEL]

    hostile = visit(document, "#provider=%3Cimg%20src=x%20onerror=alert(1)%3E")
    assert "This is not an address" in hostile.texts["one"]


@pytest.mark.parametrize("name", ["index.html", "market.html"])
def test_the_policy_allows_only_own_files(name: str) -> None:
    page = Page((WEBSITE / name).read_text("utf-8"))
    policy = next(a["content"] for t, a in page.elements if a.get("http-equiv") == "Content-Security-Policy")
    assert policy is not None
    rules = dict(rule.strip().split(" ", 1) for rule in policy.split(";"))
    assert rules.pop("require-trusted-types-for") == "'script'"
    assert rules["default-src"] == rules["base-uri"] == rules["form-action"] == rules["trusted-types"] == "'none'"
    assert set(rules.values()) == {"'none'", "'self'"}


def test_numbers_and_commands(document: dict[str, Any], visit: Callable[..., Page]) -> None:
    page = visit(document, f"#provider={GOOD.lower()}")
    models = page.texts["models"]
    assert f"{MODEL}|2|0.20|0.06|0.80|0.90|" in models  # The lowest of each price.
    # ceil(25,000,001 * 150 / 10,000) = 375,001, as `feeFor` in the contract.
    assert "0.375001 USDC" in page.texts["cost"] and "25.375002 USDC" in page.texts["cost"]
    assert "--bond |25.000001| --private-key-file" in page.texts["sell"]
    assert f"TIMP_MARKET_ADDRESS=|0x{'11' * 20}|" in page.texts["buy"]
    assert f"TIMP_CONTRACT_ADDRESS=|0x{'22' * 20}|" in page.texts["buy"]
    assert f"--model |{MODEL}|" in page.texts["buy"]
    one = page.texts["one"]
    assert "Settled jobs|2|" in one and "Paid by buyers|1.234567 USDC|" in one
    assert "Creator's share|0.012345 USDC|" in one and "|1.222222 USDC|" in one
    assert "Current listings|1 of 2|" in one
    assert "27 days left" in page.texts["one-list"] and "ran out" in page.texts["one-list"]
    tiles = page.texts["tiles"]
    assert "6.06|6.00 listing fees, 0.062345 share of answers. 6.00 of" in tiles
    assert "|6.23|3 settled jobs|" in tiles and "Providers listed now|2|3 listings|" in tiles
    assert "Wallets that ever bought|2|" in tiles
    # The day of the second visit of B1 and the first of B2.
    assert "|5.234567|2|2|1|1|0|" in page.texts["days"]


def test_states(document: dict[str, Any], visit: Callable[..., Page]) -> None:
    missing = visit(None)
    assert missing.state() == "error" and "cannot be reached" in missing.texts["status"]
    assert "Try again" in missing.texts["status"] and "models" not in missing.texts
    for broken in ("<html>", "{}", json.dumps({**document, "schema": 2}), json.dumps({**document, "terms": None}),
                   json.dumps({**document, "listings": [{**document["listings"][0], "provider": None}]})):  # fmt: skip
        page = visit(broken)
        assert page.state() == "error" and "cannot be read" in page.texts["status"]
    before = visit({**document, "block": None})
    assert before.state() == "error" and "no market data yet" in before.texts["status"]
    old = visit({**document, "block_time": document["block_time"] - 3 * DAY})
    assert old.state() == "ready" and "These numbers are old" in old.texts["status"]
    assert "3 days ago" in old.texts["status"] and "left" not in old.texts["offers"]
    unknown = visit(document, "#provider=0x" + "9" * 40)
    assert "No listing of this address up to 20" in unknown.texts["one"]
    empty = {**document, "listings": [], "models": []}
    empty["creator"] = {"listing_fees": 0, "answer_fees": 0, "unswept": 0, "daily": []}
    page = visit(empty)
    assert page.state() == "ready" and "Nobody has listed a machine yet" in page.texts["status"]
    assert "No provider is listed" in page.texts["models"] and "Nothing in this period" in page.texts["charts"]


def test_the_selling_steps_name_every_setting_of_the_machine() -> None:
    read = set(re.findall(r'"(TIMP_[A-Z_]+)"', inspect.getsource(provider._load_operator_settings)))
    assert {"TIMP_RPC_URL", "TIMP_OUTBOX_TOKEN", "TIMP_MARKET_ADDRESS"} <= read
    # The market page links to the steps, so that they are kept in one place.
    market = (WEBSITE / "market.html").read_text("utf-8")
    assert 'href="docs/sell.html"' in market and 'href="docs/phala.html"' in market
    selling = (WEBSITE / "docs-src" / "sell.md").read_text("utf-8")
    assert not {name for name in read if name not in selling}


@pytest.mark.parametrize("fragment", [f"#provider={GOOD}", "#buy", "#sell", "#numbers"])
def test_old_links_to_the_front_page_reach_the_market(fragment: str, visit: Callable[..., Page]) -> None:
    page = visit(None, fragment, name="index.html")
    assert "<title>Freepi · Inference market</title>" in page.html


def _typed(values: dict[str, str]) -> str:
    return f"""const timer = setInterval(() => {{
      if (document.body.dataset.state !== "ready") return;
      clearInterval(timer);
      for (const [id, value] of Object.entries({json.dumps(values)})) {{
        const node = document.getElementById(id);
        node.value = value;
        node.dispatchEvent(new Event("input"));
      }}
    }}, 10);"""


def test_break_even(document: dict[str, Any], visit: Callable[..., Page]) -> None:
    document["terms"] = {**document["terms"], "listing_fee_bps": 0, "answer_fee_bps": 500}

    def busy(server: str, price: str, speed: str) -> str:
        return visit(document, script=_typed({"server": server, "price": price, "speed": speed})).texts["busy"]

    assert "53.6%" in busy("5.50", "2.00", "1500")
    assert "cannot pay" in busy("11", "2.00", "1500")
    assert "only just breaks even" in busy("10.26", "2.00", "1500")  # 10.80 an hour, less 5%.
    for wrong in (("0", "2", "1500"), ("5.50", "two", "1500"), ("5.50", "2", "0")):
        shown = busy(*wrong)
        assert "above zero" in shown and "NaN" not in shown and "%" not in shown

    # Only the price is filled in: the lowest answer price of the model in the data.
    start = visit(document, script="""const timer = setInterval(() => {
      if (document.body.dataset.state !== "ready") return;
      clearInterval(timer);
      for (const id of ["server", "price", "speed"]) document.getElementById("busy").append(`[${document.getElementById(id).value}]`);
    }, 10);""")
    assert "[][0.80][]" in start.texts["busy"].replace("|", "")


def test_old_numbers_say_what_stopped(document: dict[str, Any], visit: Callable[..., Page]) -> None:
    now = int(time.time())
    late = {**document, "block_time": now - 3 * 3600}
    stopped = visit({**late, "updated_at": now - 3 * 3600}).texts["status"]
    assert "The indexer has stopped" in stopped and "These numbers are old" in stopped
    behind = visit({**late, "updated_at": now}).texts["status"]
    assert "its node is behind" in behind and "indexer has stopped" not in behind
    # A file that was not written for a while, with a block that is still recent.
    assert "stopped" not in visit({**document, "updated_at": now - 3600}).texts["status"]


def _later(before: str, after: str) -> str:
    """Run `before` when the page is ready, and `after` once it has read the file again.

    A fake answer must not be a real `Response`: the simulated time runs on while the browser reads one.
    """
    return f"""const timer = setInterval(() => {{
      if (document.body.dataset.state !== "ready") return;
      clearInterval(timer);
      const $ = (id) => document.getElementById(id);
      {before}
      setTimeout(() => {{ {after} }}, 70000);
    }}, 10);"""


def test_the_page_reads_the_file_again(document: dict[str, Any], visit: Callable[..., Page]) -> None:
    newer = json.loads(json.dumps(document))
    newer["block"] = 5678
    next(x for x in newer["models"] if x["model"] == MODEL)["min_rates"] = [100_000, 30_000, 400_000, 450_000]
    script = _later(
        f"""$("bond").value = "300";
        $("server").focus();
        window.fetch = async () => ({{ok: true, text: async () => {json.dumps(json.dumps(newer))}}});""",
        """$("busy").textContent = `[${$("bond").value}][${$("price").value}][${document.activeElement.id}]`;""",
    )
    page = visit(document, script=script, milliseconds=90_000)
    assert "block 5,678" in page.texts["source"] and "0.10|0.03|0.40|0.45|" in page.texts["models"]
    # The typed bond and the focus stay. The price, which nobody typed, follows the data.
    assert "[300][0.40][server]" in page.texts["busy"]

    failing = _later("window.fetch = async () => { throw new Error(); };", "")
    page = visit(document, script=failing, milliseconds=90_000)
    assert page.state() == "ready" and "could not be fetched" in page.texts["status"]
    assert MODEL in page.texts["models"]


def test_two_refreshes_keep_what_a_person_did(document: dict[str, Any], visit: Callable[..., Page]) -> None:
    def priced(answer: int) -> str:
        changed = json.loads(json.dumps(document))
        next(x for x in changed["models"] if x["model"] == MODEL)["min_rates"][2] = answer
        return json.dumps(json.dumps(changed))

    # The typed price is what the next refresh suggests. The one after it must not take it for a suggestion.
    script = _later(
        f"""const answers = [{priced(600_000)}, {priced(400_000)}];
        window.fetch = async () => ({{ok: true, text: async () => answers.length > 1 ? answers.shift() : answers[0]}});
        $("price").value = "0.60";
        $("price").dispatchEvent(new Event("input"));
        const link = [...document.querySelectorAll('a[href^="#provider="]')].at(-1);
        window.was = link.getAttribute("href");
        link.focus();""",
        """setTimeout(() => {
          const now = document.activeElement.getAttribute("href");
          $("busy").textContent = `[${$("price").value}][${now === window.was}]`;
        }, 60000);""",
    )
    page = visit(document, script=script, milliseconds=150_000)
    assert "0.40" in page.texts["models"] and "[0.60][true]" in page.texts["busy"]


def test_a_page_opened_too_early_recovers_by_itself(document: dict[str, Any], visit: Callable[..., Page]) -> None:
    script = f"""const timer = setInterval(() => {{
      if (document.body.dataset.state !== "error") return;
      clearInterval(timer);
      window.fetch = async () => ({{ok: true, text: async () => {json.dumps(json.dumps(document))}}});
    }}, 10);"""
    page = visit({**document, "block": None}, script=script, milliseconds=90_000)
    assert page.state() == "ready" and MODEL in page.texts["models"]
