// Reads the file of timp/indexer.py and shows it. See protocol/spec/INDEXER.md.
// Everything in that file can be hostile text. It only ever becomes a text node: no innerHTML, no links.
"use strict";

const OLD_SECONDS = 2 * 3600; // The finalized block that the indexer reads is normally some 20 minutes old.
const IDLE_SECONDS = 600; // The indexer writes `updated_at` about once a minute.
const REFRESH_MS = 60 * 1000;
const PAGE = 10;
const CHAINS = { 8453: "Base", 84532: "Base Sepolia (test network)" };
const ADDRESS = /^0x[0-9a-fA-F]{40}$/;
const HASH = /^0x[0-9a-f]{64}$/;
// Names that are safe inside a shell command that people copy.
const PLAIN_NAME = /^[A-Za-z0-9][A-Za-z0-9._\/:-]{0,199}$/;
const STATES = {
  active: "Listed",
  expired: "Fee ran out",
  leaving: "Left, bond not taken back yet",
  gone: "Left, bond taken back",
};

const $ = (id) => document.getElementById(id);
let data = null;
let old = false;

function el(tag, props = {}, ...children) {
  const node = document.createElement(tag);
  for (const [name, value] of Object.entries(props)) {
    if (name === "class") node.className = value;
    else if (name.startsWith("on")) node.addEventListener(name.slice(2), value);
    else node.setAttribute(name, value);
  }
  node.append(...children.map((c) => (c instanceof Node ? c : document.createTextNode(String(c)))));
  return node;
}

/* Numbers. Amounts are integers in millionths of a USDC. */
const count = (n) => n.toLocaleString("en-US");
const usdc = (micro) => (Number(micro) / 1e6).toLocaleString("en-US", { minimumFractionDigits: 2, maximumFractionDigits: 6 });
const short = (micro) => (micro >= 1e6
  ? (micro / 1e6).toLocaleString("en-US", { minimumFractionDigits: 2, maximumFractionDigits: 2 }) : usdc(micro));
const percent = (bps) => `${bps / 100}%`;
const when = (seconds) => new Date(seconds * 1000).toISOString().slice(0, 16).replace("T", " ") + " UTC";
const day = (seconds) => new Date(seconds * 1000).toISOString().slice(0, 10);
const plural = (n, one) => `${count(n)} ${one}${n === 1 ? "" : "s"}`;

/** ProviderMarket.feeFor: the fee for 30 days, rounded up. Both arguments and the result are BigInt. */
const feeFor = (bond, bps) => (bond * bps + 9999n) / 10000n;

function parseUsdc(text) {
  const match = /^(\d{1,12})(?:\.(\d{1,6}))?$/.exec(text.trim());
  return match && BigInt(match[1]) * 1000000n + BigInt((match[2] || "").padEnd(6, "0"));
}

function exactUsdc(micro) {
  const cents = (micro % 1000000n).toString().padStart(6, "0").replace(/0{1,4}$/, "");
  return `${(micro / 1000000n).toLocaleString("en-US")}.${cents} USDC`;
}

/** A table that shows PAGE rows and a button for more. Columns: [heading, cell(row), right-aligned?]. */
function table(target, caption, columns, rows) {
  const body = el("tbody", { role: "rowgroup" });
  const head = columns.map(([name, , right]) => el("th", { role: "columnheader", scope: "col", class: right ? "r" : "" }, name));
  const more = el("button", { type: "button", class: "btn ghost" });
  const open = target.querySelectorAll("tbody > tr").length; // Rows that the reader had opened.
  let shown = 0;
  const add = () => {
    const first = shown;
    for (const row of rows.slice(shown, shown + PAGE)) {
      const cells = columns.map(([name, cell, right]) => el("td", { role: "cell", "data-label": name, class: right ? "r" : "" }, cell(row)));
      body.append(el("tr", { role: "row" }, ...cells));
      shown += 1;
    }
    more.hidden = shown >= rows.length;
    more.textContent = `Show ${count(Math.min(PAGE, rows.length - shown))} more of ${count(rows.length)}`;
    return body.children[first];
  };
  add();
  while (shown < Math.min(open, rows.length)) add();
  more.addEventListener("click", () => {
    const row = add();
    row.tabIndex = -1;
    row.focus({ preventScroll: true });
  });
  target.replaceChildren(
    el("table", { role: "table", "aria-label": caption }, el("thead", { role: "rowgroup" }, el("tr", { role: "row" }, ...head)), body), more,
  );
}

const nothing = (target, text) => target.replaceChildren(el("p", { class: "quiet" }, text));

function modelCell(model) {
  if (!HASH.test(model)) return el("span", {}, el("bdi", { class: "mono" }, model));
  return el("span", {}, "Unnamed model", el("span", { class: "sub mono" }, model));
}

const RATES = [["Input", 0], ["Cached input", 1], ["Answer", 2], ["Reasoning", 3]];
const rateColumns = (rates) => RATES.map(([name, i]) => [name, (x) => usdc(rates(x)[i]), true]);

function paidUntil(x) {
  if (x.state === "leaving" || x.state === "gone") return "–";
  const left = Math.floor((x.paid_until - data.block_time) / 86400);
  const note = x.state === "expired" ? "ran out" : old ? "" : left < 1 ? "less than a day left" : `${plural(left, "day")} left`;
  return el("span", { class: "date" }, day(x.paid_until), el("span", { class: "sub" }, note));
}

/* Buyers */
function showModels() {
  // A stranger can list any hash. Names come from the operator of the indexer, so they go first.
  const rows = [...data.models].sort((a, b) => HASH.test(a.model) - HASH.test(b.model) || b.providers - a.providers);
  if (rows.length) {
    table($("models"), "Models", [["Model", (x) => modelCell(x.model)], ["Providers", (x) => count(x.providers), true], ...rateColumns((x) => x.min_rates)], rows);
  } else nothing($("models"), "No provider is listed at the moment.");

  const names = rows.map((x) => x.model).filter((name) => PLAIN_NAME.test(name) && !HASH.test(name));
  $("pick-wrap").hidden = !names.length;
  options($("pick"), names);
  fill("model", $("pick").value || "MODEL");
  $("calc-pick").hidden = !names.length;
  options($("calc-model"), names);
  suggest($("price"), lowestPrice());
  showBusy();
}

/** Keeps the chosen name. An unchanged list stays as it is, so that an open one does not close. */
function options(select, names) {
  if (names.join("\n") === [...select.options].map((x) => x.value).join("\n")) return;
  const chosen = select.value;
  select.replaceChildren(...names.map((name) => el("option", { value: name }, name)));
  if (names.includes(chosen)) select.value = chosen;
}

/** Fill a field, but never over what a person typed. */
function suggest(input, value) {
  if (!input.dataset.typed && input.value === (input.dataset.suggested || "")) input.value = value;
  input.dataset.suggested = value;
}

function fill(name, text) {
  for (const node of document.querySelectorAll(`[data-fill="${name}"]`)) node.textContent = text;
}

/* Providers */
function showCost() {
  const { min_bond: least, listing_fee_bps: bps, answer_fee_bps: share } = data.terms;
  const bond = parseUsdc($("bond").value);
  const problem = bond === null ? "Write an amount such as 100 or 100.50."
    : bond < BigInt(least) ? `The smallest bond is ${exactUsdc(BigInt(least))}.` : "";
  $("bond").setAttribute("aria-invalid", String(Boolean(problem)));
  $("bond-hint").className = problem ? "bad" : "quiet";
  $("bond-hint").textContent = problem || `At least ${exactUsdc(BigInt(least))}.`;
  fill("bond", problem ? "BOND_IN_USDC" : exactUsdc(bond).replace(/,| USDC/g, ""));
  if (problem) return $("cost").replaceChildren();
  const fee = feeFor(bond, BigInt(bps));
  facts($("cost"), [
    [`Listing fee for 30 days (${percent(bps)} of the bond)`, exactUsdc(fee)],
    ["To pay when you list: bond and first fee", exactUsdc(bond + fee)],
    ["Creator's share of each answer", `${percent(share)} of the price, taken from your part`],
  ]);
}

/* Does it pay? */
function lowestPrice() {
  const model = data.models.find((x) => x.model === $("calc-model").value);
  return model ? exactUsdc(BigInt(model.min_rates[2])).replace(/,| USDC/g, "") : "";
}

/** The share of the time that the machine must answer to pay for itself. */
function showBusy() {
  const { listing_fee_bps: bps, answer_fee_bps: share } = data.terms;
  let bad = false;
  const [server, price, speed] = ["server", "price", "speed"].map((id) => {
    const text = $(id).value.trim();
    const n = /^(\d+(\.\d*)?|\.\d+)$/.test(text) ? Number(text) : NaN;
    const wrong = Boolean(text) && !(n > 0 && n < 1e12);
    $(id).setAttribute("aria-invalid", String(wrong));
    bad ||= wrong;
    return text && !wrong ? n : null;
  });
  const bond = parseUsdc($("bond").value);
  let result;
  if (bad) result = "Write each number above zero, without commas, such as 1500 or 5.50.";
  else if (server === null || price === null || speed === null) result = "Fill in all three numbers.";
  else if (bond === null || bond < BigInt(data.terms.min_bond)) result = "Correct the bond above.";
  else {
    const cost = server + Number(feeFor(bond, BigInt(bps))) / 1e6 / (30 * 24); // An hour.
    const income = (speed * 3600 / 1e6) * price * (1 - share / 10000); // An hour of answering.
    const needed = ((100 * cost) / income).toFixed(1); // Rounded first, so that "100.0" is break-even.
    result = needed < 100
      ? `It pays if the machine is busy more than ${needed}% of the time. That covers the server, the listing fee and the creator's share.`
      : needed === "100.0"
        ? "It only just breaks even, and only if the machine is busy all the time. Nothing is left over."
        : "It cannot pay at these numbers: even busy all the time, it does not cover the server, the listing fee and the creator's share.";
  }
  $("busy").className = bad ? "bad" : "";
  if ($("busy").textContent !== result) $("busy").textContent = result;
}

function facts(target, rows) {
  if (target.textContent === rows.flat().join("")) return; // Live regions would be read again.
  target.replaceChildren(...rows.flatMap(([name, value]) => [el("dt", {}, name), el("dd", {}, value)]));
}

function showOffers() {
  const rows = data.listings.filter((x) => x.state === "active" && x.url).sort((a, b) => b.bond - a.bond);
  if (!rows.length) return nothing($("offers"), "No provider is listed at the moment.");
  table($("offers"), "Current listings", [
    ["Model", (x) => modelCell(x.model)],
    ["Provider", (x) => el("span", {}, providerLink(x.provider), el("bdi", { class: "sub mono" }, x.url))],
    ...rateColumns((x) => x.rates),
    ["Bond, USDC", (x) => usdc(x.bond), true],
    ["Fee paid until", paidUntil],
  ], rows);
}

function providerLink(address) {
  if (!ADDRESS.test(address)) return el("bdi", { class: "mono" }, address);
  const again = () => { if (location.hash === `#provider=${address}`) openProvider(); }; // No hashchange then.
  return el("a", { class: "mono", href: `#provider=${address}`, "aria-label": `Provider ${address}`, onclick: again }, `${address.slice(0, 8)}…${address.slice(-6)}`);
}

/* One provider. Its address is in the hash, so that the view can be bookmarked. */
function showProvider() {
  const wanted = /^#provider=(.*)$/.exec(location.hash);
  if (!wanted) return;
  let address = wanted[1].slice(0, 200);
  try {
    address = decodeURIComponent(address);
  } catch { /* Shown as it is, and refused below. */ }
  const valid = ADDRESS.test(address);
  $("address").setAttribute("aria-invalid", String(!valid));
  const none = (text) => {
    $("one-list").replaceChildren();
    nothing($("one"), text);
  };
  if (!valid) {
    none("This is not an address. It must be 0x and 40 more characters.");
    return address;
  }
  const rows = data.listings.filter((x) => x.provider.toLowerCase() === address.toLowerCase());
  if (!rows.length) {
    none(`No listing of this address up to ${when(data.block_time)}. A new one takes about 20 minutes to appear.`);
    return address;
  }
  const { provider_jobs: jobs, provider_gross: gross, provider_fees: fees } = rows[0];
  const list = el("dl", { class: "facts" });
  facts(list, [
    ["Current listings", `${count(rows.filter((x) => x.state === "active").length)} of ${count(rows.length)}`],
    ["Settled jobs", count(jobs)],
    ["Paid by buyers", `${usdc(gross)} USDC`],
    ["Creator's share", `${usdc(fees)} USDC`],
    ["Earnings, collected or not", `${usdc(gross - fees)} USDC`],
  ]);
  const about = el("p", { class: "quiet" }, "Jobs and earnings are for all machines of this address together. Jobs that no keeper has settled are not included.");
  if ($("one").textContent !== list.textContent + about.textContent) $("one").replaceChildren(list, about);
  table($("one-list"), "Listings of this provider", [
    ["Listing", (x) => el("span", {}, `No. ${x.id} `, el("span", { class: `pill ${x.state === "active" || x.state === "expired" ? x.state : ""}` }, STATES[x.state] || "Unknown"))],
    ["Model", (x) => modelCell(x.model)],
    ["Address", (x) => (x.url ? el("bdi", { class: "mono" }, x.url) : "Not usable: buyers skip it")],
    ...rateColumns((x) => x.rates),
    ["Bond, USDC", (x) => usdc(x.bond), true],
    ["Fee paid until", paidUntil],
  ], [...rows].reverse());
  return address;
}

function openProvider() {
  if (!data || !location.hash.startsWith("#provider=")) return;
  $("one-list").replaceChildren();
  $("address").value = showProvider();
  $("provider").scrollIntoView();
  $("provider-h").focus({ preventScroll: true });
}

/* Creator */
const CHARTS = [
  ["Income of the creator", "USDC", [["Listing fees", (d) => d.listing_fees], ["Share of answers", (d) => d.answer_fees]]],
  ["Volume: paid by buyers", "USDC", [["Volume", (d) => d.gross]]],
  ["Providers with a settled job", "", [["Providers", (d) => d.active_providers]]],
  ["Wallets that bought", "", [["Returning", (d) => d.unique_buyers - d.new_buyers], ["New", (d) => d.new_buyers]]],
];
const ZERO = { listing_fees: 0, answer_fees: 0, gross: 0, jobs: 0, unique_buyers: 0, new_buyers: 0, active_providers: 0, listings: 0 };

/** The file leaves out days without activity. They are zero, and a chart must show them. */
function lastDays(n) {
  const byDate = new Map(data.creator.daily.map((d) => [d.date, d]));
  return Array.from({ length: n }, (_, i) => {
    const date = day(data.block_time - (n - 1 - i) * 86400);
    return byDate.get(date) || { date, ...ZERO };
  });
}

/** The next round number at or above the highest column. */
function ceiling(value) {
  const power = 10 ** Math.floor(Math.log10(value));
  return Math.round([1, 2, 3, 4, 5, 6, 8, 10].find((m) => m * power >= value) * power);
}

function chart([title, unit, series], days) {
  const text = (value) => (unit ? `${usdc(value)} ${unit}` : count(value));
  const top = ceiling(Math.max(1, ...days.map((d) => series.reduce((sum, [, get]) => sum + get(d), 0))));
  const readout = el("p", { class: "readout" });
  const show = (d) => {
    const parts = series.flatMap(([name, get], i) => [
      ...(series.length > 1 ? [el("i", { class: `s${i + 1}` })] : []), d ? `${series.length > 1 ? `${name}: ` : ""}${text(get(d))}` : series.length > 1 ? name : "",
    ]);
    readout.replaceChildren(...(d ? [`${d.date}  `] : []), ...parts);
  };
  show(null);
  const empty = days.every((d) => series.every(([, get]) => !get(d)));
  const plot = el("div", { class: days.length > 40 ? "plot dense" : "plot", "aria-hidden": "true", onpointerleave: () => show(null) });
  for (const d of days) {
    const column = el("div", { class: "day", onpointerenter: () => show(d), onclick: () => show(d) });
    series.forEach(([, get], i) => {
      if (!get(d)) return;
      const bar = el("b", { class: `s${i + 1}` });
      bar.style.height = `${(100 * get(d)) / top}%`;
      column.append(bar);
    });
    plot.append(column);
  }
  return el("figure", {}, el("figcaption", {}, el("strong", {}, title), readout),
    empty ? el("p", { class: "quiet" }, "Nothing in this period.") : el("div", {},
      el("div", { class: "top", "aria-hidden": "true" }, text(top)), plot,
      el("div", { class: "ends" }, el("span", {}, days[0].date), el("span", {}, `${days[days.length - 1].date}, not over`))));
}

function showCharts() {
  const days = lastDays(Number(document.querySelector("[name=range]:checked").value));
  $("charts").replaceChildren(...CHARTS.map((c) => chart(c, days)));
}

function showNumbers() {
  const { creator, listings } = data;
  const sum = (field) => creator.daily.reduce((total, d) => total + d[field], 0);
  const active = listings.filter((x) => x.state === "active" && x.url);
  const wallets = sum("new_buyers");
  const tile = (name, big, small) => el("div", {}, el("dt", {}, name), el("dd", { class: "big" }, big), el("dd", { class: "small" }, small));
  $("tiles").replaceChildren(
    tile("Creator's income, USDC", short(creator.listing_fees + creator.answer_fees), `${usdc(creator.listing_fees)} listing fees, ${usdc(creator.answer_fees)} share of answers. ${usdc(creator.unswept)} of the listing fees not sent on yet`),
    tile("Volume, USDC", short(sum("gross")), `${plural(sum("jobs"), "settled job")}`),
    tile("Providers listed now", count(new Set(active.map((x) => x.provider)).size), plural(active.length, "listing")),
    tile("Wallets that ever bought", count(wallets), "Through the payment contract"),
  );
  showCharts();
  const rows = [...creator.daily].reverse();
  if (!rows.length) return nothing($("days"), "No activity yet.");
  table($("days"), "Activity by day", [
    ["Day", (d) => d.date],
    ["Listing fees, USDC", (d) => usdc(d.listing_fees), true],
    ["Share of answers, USDC", (d) => usdc(d.answer_fees), true],
    ["Volume, USDC", (d) => usdc(d.gross), true],
    ["Jobs", (d) => count(d.jobs), true],
    ["Providers with a job", (d) => count(d.active_providers), true],
    ["New wallets", (d) => count(d.new_buyers), true],
    ["Returning wallets", (d) => count(d.unique_buyers - d.new_buyers), true],
    ["New listings", (d) => count(d.listings), true],
  ], rows);
}

/* States */
function status(kind, text, failed) {
  const same = `${kind} ${text}`;
  if ($("status").dataset.shown === same) return; // A screen reader would read it again.
  $("status").dataset.shown = same;
  $("status").className = `status ${kind}`;
  $("status").replaceChildren(text, ...(failed ? [el("button", { type: "button", class: "btn", onclick: retry }, "Try again")] : []));
}

function noData(state, text) {
  document.body.dataset.state = state;
  for (const node of document.querySelectorAll(".nodata")) node.textContent = text;
}

class Problem extends Error {}

const UNREADABLE = "The market data cannot be read. It may come from another version of the indexer.";

async function fetchData() {
  let found;
  try {
    const answer = await fetch(document.querySelector('meta[name="market-data"]').content, {
      cache: "no-cache", credentials: "omit", signal: AbortSignal.timeout(30000),
    });
    if (!answer.ok) throw new Error();
    found = await answer.text();
  } catch {
    throw new Problem("The market data cannot be reached.");
  }
  try {
    const parsed = JSON.parse(found);
    if (parsed.schema !== 1) throw new Error();
    return parsed;
  } catch {
    throw new Problem(UNREADABLE);
  }
}

async function load(quiet) {
  if (!quiet) {
    status("", "Loading the market data…");
    noData("loading", "Loading…");
  }
  try {
    data = await fetchData();
    if (data.block !== null) {
      try {
        show();
        document.body.dataset.state = "ready";
        openProvider();
      } catch {
        throw new Problem(UNREADABLE);
      }
    }
  } catch (error) {
    data = null;
    status("bad", error instanceof Problem ? error.message : "The market data cannot be shown.", true);
    return noData("error", "Not available without the market data.");
  }
  if (data.block === null) {
    data = null;
    status("warn", "There is no market data yet. The indexer has not read its first block.", true);
    noData("error", "No market data yet.");
  }
}

/** Read the file again. The reader's focus, place and typed values stay, and so does the last good data. */
let refreshing = false;
async function refresh() {
  if (refreshing || document.hidden || document.body.dataset.state === "loading") return;
  refreshing = true;
  if (!data || data.block === null) { // Nothing was shown yet.
    await load(true);
    refreshing = false;
    return;
  }
  const last = data;
  try {
    const next = await fetchData();
    if (next.block === null) throw new Error();
    const focused = document.activeElement;
    const box = focused.parentElement && focused.parentElement.closest("[id]");
    const controls = () => [...$(box.id).querySelectorAll("a, button, tr")].filter((x) => !x.hidden);
    const place = box ? controls().indexOf(focused) : -1;
    const href = focused.getAttribute("href");
    try {
      data = next;
      show();
      showProvider();
    } catch (error) {
      data = last;
      show();
      showProvider();
      throw error;
    } finally {
      if (!focused.isConnected && place >= 0) { // A table was drawn again.
        const now = controls();
        const same = (x) => href && x && x.getAttribute("href") === href;
        const node = same(now[place]) ? now[place] : now.find(same) || now[Math.min(place, now.length - 1)];
        if (node) {
          if (node.tagName === "TR") node.tabIndex = -1;
          node.focus({ preventScroll: true });
        }
      }
    }
  } catch {
    showAge(true);
  } finally {
    refreshing = false;
  }
}

/** The button that was pressed is gone afterwards, so give the focus a new place. */
async function retry() {
  await load();
  if (document.activeElement === document.body) (document.querySelector("#status button") || $("main")).focus();
}

function check(listing) {
  const texts = [listing.provider, listing.model, listing.url === null ? "" : listing.url];
  const numbers = [listing.id, listing.bond, listing.paid_until, listing.provider_jobs, listing.provider_gross, listing.provider_fees, ...listing.rates];
  if (listing.rates.length !== 4 || !texts.every((x) => typeof x === "string") || !numbers.every(Number.isFinite)) throw new Error();
}

function show() {
  old = Date.now() / 1000 - data.block_time > OLD_SECONDS;
  data.listings.forEach(check);
  for (const name of ["market", "contract"]) {
    if (!ADDRESS.test(data[name])) throw new Error();
    fill(name, data[name]);
  }
  showModels();
  suggest($("bond"), exactUsdc(BigInt(data.terms.min_bond)).replace(/,|\.00 USDC| USDC/g, ""));
  showCost();
  showBusy();
  showOffers();
  showNumbers();
  showAge();
  $("source").textContent = `${chainName()}, block ${count(data.block)}. Market ${data.market}. Payments ${data.contract}.`;
}

const chainName = () => CHAINS[data.chain_id] || `Chain ${data.chain_id}`;

function showAge(unfetched) {
  const now = Date.now() / 1000;
  const age = now - data.block_time;
  const hours = Math.floor(age / 3600);
  const late = `These numbers are old. They are from ${when(data.block_time)}, ${hours < 48 ? plural(hours, "hour") : plural(Math.floor(hours / 24), "day")} ago. Listings and prices may have changed.`;
  if (unfetched) {
    status("warn", `The latest market data could not be fetched. ${age > OLD_SECONDS ? late : `Still showing the numbers from ${when(data.block_time)}.`}`);
  } else if (age > OLD_SECONDS) {
    // A file without `updated_at` cannot say which of the two it is.
    const idle = now - data.updated_at;
    const why = idle > IDLE_SECONDS ? "The indexer has stopped. " : idle <= IDLE_SECONDS ? "The blockchain or its node is behind. " : "";
    status("warn", why + late);
  } else status("", `${chainName()}. ${data.listings.length ? "" : "Nobody has listed a machine yet. "}Numbers from ${when(data.block_time)}.`);
}

for (const block of document.querySelectorAll("pre")) {
  const button = el("button", { type: "button", class: "copy", "aria-label": "Copy the command" }, "Copy");
  button.addEventListener("click", async () => {
    let done = "Copied";
    try {
      await navigator.clipboard.writeText(block.querySelector("code").textContent);
    } catch {
      done = "Select it";
    }
    button.textContent = done;
    setTimeout(() => { button.textContent = "Copy"; }, 1500);
  });
  block.append(button);
}
$("bond").addEventListener("input", showCost);
$("pick").addEventListener("change", () => fill("model", $("pick").value));
$("calc-model").addEventListener("change", () => {
  $("price").dataset.typed = "";
  $("price").value = $("price").dataset.suggested = lowestPrice(); // Another model: its price replaces a typed one.
  showBusy();
});
for (const id of ["bond", "price"]) $(id).addEventListener("input", (event) => { event.target.dataset.typed = event.target.value && "yes"; });
for (const id of ["bond", "server", "price", "speed"]) $(id).addEventListener("input", showBusy);
$("range").addEventListener("change", showCharts);
$("lookup").addEventListener("submit", (event) => {
  event.preventDefault();
  const hash = `#provider=${encodeURIComponent($("address").value.trim())}`;
  if (location.hash === hash) openProvider();
  else location.hash = hash;
});
window.addEventListener("hashchange", openProvider);
// A page that stays open keeps up. A hidden one asks nothing.
setInterval(refresh, REFRESH_MS);
document.addEventListener("visibilitychange", refresh);
load();
