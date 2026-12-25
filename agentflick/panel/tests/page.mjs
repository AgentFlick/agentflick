// Runs the page's own script without a browser: node page.mjs <index.html> < events.jsonl
// The DOM is a stub, and the clock is the events' own `t`, so timers fire between the events. Prints what the page says as JSON.
import fs from "node:fs";
import vm from "node:vm";

const html = fs.readFileSync(process.argv[2], "utf8");
const script = [...html.matchAll(/<script>([\s\S]*?)<\/script>/g)].map((m) => m[1]).join("\n");
const elements = new Map(), timers = new Map(), fetched = [];
let now = 0;

function element(id) {
  if (!elements.has(id)) {
    const own = { innerHTML: "", textContent: "", hidden: false, dataset: {}, value: "", offsetWidth: 1 };
    const methods = { classList: { add() {}, remove() {}, toggle() {}, contains: () => false }, style: { setProperty() {} },
                      querySelectorAll: () => [], querySelector: () => element(`${id}/child`) };
    elements.set(id, new Proxy(own, { get: (t, k) => k in t ? t[k] : methods[k] ?? (typeof k === "symbol" ? undefined : () => undefined) }));
  }
  return elements.get(id);
}

const nothing = () => undefined, none = () => null;
const store = { getItem: none, setItem: nothing, removeItem: nothing };
const page = vm.createContext({
  document: { getElementById: element, querySelector: element, querySelectorAll: () => [], createElement: element, addEventListener: nothing, fonts: { ready: Promise.resolve() } },
  matchMedia: () => ({ matches: true, addEventListener: nothing }), requestAnimationFrame: nothing, cancelAnimationFrame: nothing,
  setTimeout: (f, ms) => timers.set(timers.size + 1, { at: now + ms, f }).size, clearTimeout: (id) => timers.get(id) && (timers.get(id).at = Infinity),
  setInterval: nothing, clearInterval: nothing, addEventListener: nothing, location: { hash: "#administration" }, sessionStorage: store, localStorage: store, navigator: {},
  fetch: async (url) => { fetched.push(url); throw new Error("offline"); }, EventSource: class { addEventListener() {} close() {} }, URL, performance, console });
page.window = page.globalThis = page;
vm.runInContext(`${script}\n;globalThis.page = { handle, verdict, renderReports, renderConns, renderPending, renderAudit, admin };`, page);

const tick = () => { for (const timer of timers.values()) if (timer.at <= now) { timer.at = Infinity; timer.f(); } };
fetched.length = 0;
for (const line of fs.readFileSync(0, "utf8").split("\n").filter(Boolean)) {
  const event = JSON.parse(line);
  now = event.t * 1000;
  tick();
  if (event.config) page.page.admin.config = event.config;
  else page.page.handle(event);
}
page.page.renderReports();
page.page.renderConns();
page.page.renderPending();
page.page.renderAudit();
const plain = (id) => element(id).innerHTML.replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim();
const { tone, title, sub, fact } = page.page.verdict();
console.log(JSON.stringify({ tone, title, sub, fact, reports: plain("reports"), connections: plain("conns"), pending: plain("pending"), audit: plain("audit"), fetched }));
process.exit(0);
