// Links from before the front page moved. The market page handles them.
if (/^#(provider=|buy|sell|mine|numbers)/.test(location.hash)) location.replace("market.html" + location.hash);

// The picture explains the market. It is not live data.
const flow = new Flow(document.getElementById("flow"));
flow.set({
  machines: [{ id: "a", share: 0.34, open: true }, { id: "b", share: 0.24, open: true }, { id: "c", share: 0, open: false },
             { id: "d", share: 0.27, open: true }, { id: "e", share: 0.15, open: true }],
  words: 0.8, money: "flow", known: true,
});
flow.settle(16);
flow.draw();

// A tour: one bead goes from the question to the payment.
const list = document.getElementById("stations"), steps = [...list.children];
const follow = document.getElementById("follow"), pause = document.getElementById("pause");
let timer = 0;
function stop() {
  clearInterval(timer);
  timer = 0;
  flow.focus = null;
  list.classList.remove("touring");
  follow.textContent = "Follow one question";
  flow.kick();
}
function show(i) {
  if (i >= steps.length) return stop();
  steps.forEach((li, k) => li.classList.toggle("on", k === i));
  flow.focus = { at: Number(steps[i].dataset.at) };
  flow.kick();
}
follow.addEventListener("click", () => {
  if (timer) return stop();
  let i = 0;
  flow.fpos = 0;
  if (flow.paused) pause.click();
  list.classList.add("touring");
  follow.textContent = "Stop";
  show(0);
  timer = setInterval(() => show(++i), 3500);
});
pause.addEventListener("click", () => {
  flow.paused = !flow.paused;
  pause.textContent = flow.paused ? "Play" : "Pause";
  flow.kick();
});
follow.hidden = false;
pause.hidden = matchMedia("(prefers-reduced-motion: reduce)").matches;
