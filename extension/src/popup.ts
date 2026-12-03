// The toolbar popup. Unlock, this site's logins (Fill, copy), search the vault,
// the generator, settings.
import { ask, COPY_SVG, h, iconButton, KEY_SVG, letter, TRASH_SVG, USER_SVG } from "./dom.ts";

declare const __SITE__: string;
const APP = __SITE__;
const app = document.getElementById("app")!;

interface Brief {
  id: string;
  title: string;
  username: string;
  host: string;
  type: string;
  hasTotp: boolean;
}
interface Settings {
  autofill: boolean;
  lockMinutes: number;
  lockOnSleep: boolean;
  neverSave: string[];
}
interface State {
  version: string;
  paired: boolean;
  locked: boolean;
  owner?: string;
  deviceName?: string;
  server?: string;
  host?: string;
  count: number;
  matches: Brief[];
  lastSync?: number;
  syncError?: string;
  pending: number;
  settings: Settings;
  chromeSaving: "on" | "off" | "unknown";
  error?: string;
}

let st: State;
let view: "main" | "settings" | "gen" = "main";
let query = "";
let results: Brief[] | null = null;

const ago = (ms?: number) => {
  if (!ms) return "never";
  const m = Math.round((Date.now() - ms) / 60000);
  return m < 1 ? "just now" : m < 60 ? `${m} min ago` : `${Math.round(m / 60)} h ago`;
};
const openApp = (path = "#passwords") => chrome.tabs.create({ url: `${st?.server || APP}/${path}` });

/** Apply a new state from the background, or show its error (never a blank popup). */
async function apply(msg: Record<string, unknown>) {
  const r = await ask<State>(msg);
  if (r.error || typeof r.paired !== "boolean") return flash(r.error || "Something went wrong.");
  st = r;
  render();
}

async function copy(id: string, field: string, btn: HTMLElement) {
  const r = await ask<{ value?: string }>({ t: "reveal", id, field });
  if (r.error || !r.value) return flash(r.error && r.error !== "no" ? r.error : "Nothing to copy.");
  try {
    await navigator.clipboard.writeText(r.value);
  } catch {
    return flash("The clipboard is blocked.");
  }
  btn.style.color = "var(--good)";
  setTimeout(() => (btn.style.color = ""), 1200);
}

function row(b: Brief, fill: boolean) {
  const acts = h("span", { class: "acts" });
  if (b.type === "login") {
    if (fill)
      acts.append(
        h("button", { class: "btn btn-primary", type: "button", onclick: async () => {
          const r = await ask({ t: "fill-tab", id: b.id });
          if (r.error) return flash(r.error);
          window.close();
        } }, "Fill"),
      );
    const u = iconButton(USER_SVG, "Copy the username", () => copy(b.id, "username", u));
    const p = iconButton(KEY_SVG, "Copy the password", () => copy(b.id, "password", p));
    acts.append(u, p);
    if (b.hasTotp) {
      const t = h("button", { class: "icon-btn", type: "button", title: "Copy the one-time code", "aria-label": "Copy the one-time code", onclick: () => copy(b.id, "totp", t) }, "123");
      t.style.width = "32px";
      t.style.fontSize = "11px";
      acts.append(t);
    }
  } else {
    const n = iconButton(COPY_SVG, "Copy the note", () => copy(b.id, "notes", n));
    acts.append(n);
  }
  const line = h("div", { class: "it" }, h("span", { class: "tile" }, letter(b.title)), h("span", { class: "grow" }, h("div", { class: "t" }, b.title), h("div", { class: "u" }, b.username || b.host)), acts);
  // Delete, with "Are you sure?" in the row itself
  acts.append(
    iconButton(TRASH_SVG, "Delete", () => {
      const what = b.type === "note" ? "note" : "password";
      const confirmRow = h(
        "div",
        { class: "it confirm" },
        h("span", { class: "grow" }, h("div", { class: "t" }, `Are you sure you want to delete this ${what}?`), h("div", { class: "u" }, `${b.title}${b.username ? ` · ${b.username}` : ""}`)),
        h("span", { class: "acts" }, h("button", { class: "btn btn-danger", type: "button", onclick: async (e: MouseEvent) => {
          (e.currentTarget as HTMLButtonElement).disabled = true;
          const r = await ask<{ ok?: boolean; waiting?: boolean }>({ t: "delete", id: b.id });
          if (r.error || !r.ok) return flash(r.error || "Could not delete.");
          st.matches = st.matches.filter((m) => m.id !== b.id);
          if (results) results = results.filter((m) => m.id !== b.id);
          st.count = Math.max(0, st.count - 1);
          confirmRow.remove();
          if (r.waiting) flash("Deleted here. It reaches your app when this browser is online again.");
        } }, "Delete"), h("button", { class: "btn", type: "button", onclick: () => confirmRow.replaceWith(line) }, "Cancel")),
      );
      line.replaceWith(confirmRow);
    }),
  );
  return line;
}

function flash(text: string) {
  app.querySelector(".flash")?.remove();
  app.prepend(h("div", { class: "sec flash err" }, text));
}

function top(right?: Node) {
  return h("div", { class: "top" }, h("b", { class: "grow" }, "Passwords"), right || "");
}

function render() {
  app.textContent = "";
  if (!st.paired) return renderPair();
  if (st.locked) return renderLocked();
  if (view === "settings") return renderSettings();
  if (view === "gen") return renderGen();
  const search = h("input", { class: "input", placeholder: `Search ${st.count} items`, value: query, "aria-label": "Search the vault" }) as HTMLInputElement;
  let t: ReturnType<typeof setTimeout>;
  search.addEventListener("input", () => {
    query = search.value;
    clearTimeout(t);
    t = setTimeout(async () => {
      results = query.trim() ? ((await ask<{ results: Brief[] }>({ t: "search", q: query })).results ?? []) : null;
      renderList();
    }, 120);
  });
  const status = h("span", { class: st.syncError ? "err" : "muted", title: st.syncError || "" }, st.syncError ? "Sync failed" : `Synced ${ago(st.lastSync)}`);
  app.append(top(h("span", { class: "row" }, status, h("button", { class: "btn", type: "button", onclick: () => apply({ t: "lock" }) }, "Lock"))), h("div", { class: "sec" }, search), h("div", { id: "list" }));
  renderList();
  app.append(
    h(
      "div",
      { class: "foot" },
      h("button", { class: "btn", type: "button", onclick: () => ((view = "gen"), render()) }, "Generator"),
      h("button", { class: "btn", type: "button", onclick: () => ((view = "settings"), render()) }, "Settings"),
      h("button", { class: "btn", type: "button", onclick: () => openApp() }, "Open the app"),
    ),
  );
  setTimeout(() => search.focus(), 30);
}

function renderList() {
  const box = document.getElementById("list");
  if (!box) return;
  box.textContent = "";
  if (results) {
    const here = new Set(st.matches.map((m) => m.id));
    box.append(h("div", { class: "label" }, results.length ? `${results.length} found` : "Nothing found"), h("div", { class: "list" }, ...results.map((b) => row(b, here.has(b.id)))));
    return;
  }
  if (st.host) {
    box.append(h("div", { class: "label" }, st.matches.length ? `For ${st.host}` : `Nothing saved for ${st.host}`));
    if (st.matches.length) box.append(h("div", { class: "list" }, ...st.matches.map((b) => row(b, true))));
  }
}

function renderPair() {
  const code = h("input", { class: "input mono", placeholder: "Paste a connect code", "aria-label": "Connect code" }) as HTMLInputElement;
  const err = h("div", { class: "err" });
  app.append(
    top(),
    h(
      "div",
      { class: "sec" },
      h("div", {}, "Connect this browser to your vault: open your Passwords app > Security > Connect this browser."),
      h("div", { class: "row" }, h("button", { class: "btn btn-primary", type: "button", onclick: () => openApp("#passwords/security") }, "Open the app")),
    ),
    h(
      "div",
      { class: "sec" },
      h("div", { class: "muted" }, "Or with a connect code made on the Security page:"),
      code,
      err,
      h("div", { class: "row" }, h("button", { class: "btn", type: "button", onclick: async () => {
        const r = await ask<State>({ t: "pair-code", code: code.value });
        if (r.error || typeof r.paired !== "boolean") err.textContent = r.error || "Could not connect.";
        else ((st = r), render());
      } }, "Connect")),
    ),
    h("div", { class: "foot" }, h("span", { class: "muted" }, `Version ${st.version}`)),
  );
}

function renderLocked() {
  const input = h("input", { class: "input", type: "password", placeholder: "Master password", "aria-label": "Master password", autocomplete: "off" }) as HTMLInputElement;
  const err = h("div", { class: "err" });
  const btn = h("button", { class: "btn btn-primary", type: "button" }, "Unlock");
  let busy = false;
  const go = async () => {
    if (!input.value || busy) return;
    busy = true;
    btn.setAttribute("disabled", "");
    btn.textContent = "Unlocking…";
    const r = await ask<State>({ t: "unlock", password: input.value });
    input.value = "";
    busy = false;
    btn.removeAttribute("disabled");
    btn.textContent = "Unlock";
    if (r.error) {
      err.textContent = r.error;
      return input.focus();
    }
    st = r;
    render();
  };
  btn.addEventListener("click", go);
  input.addEventListener("keydown", (e) => e.key === "Enter" && go());
  app.append(
    top(),
    h("div", { class: "sec" }, h("div", { class: "muted" }, `${st.owner || ""} · ${st.count} items`), input, err, h("div", { class: "row" }, btn)),
    h("div", { class: "foot" }, h("button", { class: "btn", type: "button", onclick: () => openApp() }, "Open the app"), st.syncError ? h("span", { class: "err r" }, st.syncError) : h("span", { class: "muted r" }, `Version ${st.version}`)),
  );
  setTimeout(() => input.focus(), 30);
}

function renderGen() {
  let length = 20;
  let digits = true;
  let symbols = true;
  const out = h("div", { class: "gen" });
  const make = async () => (out.textContent = (await ask<{ value: string }>({ t: "generate", length, digits, symbols })).value || "");
  const slider = h("input", { type: "range", min: "8", max: "64", value: "20", class: "grow", "aria-label": "Length" }) as HTMLInputElement;
  const lab = h("span", { class: "muted" }, "Length 20");
  slider.addEventListener("input", () => ((length = Number(slider.value)), (lab.textContent = `Length ${length}`), make()));
  const cb = (label: string, on: boolean, set: (v: boolean) => void) => {
    const i = h("input", { type: "checkbox" }) as HTMLInputElement;
    i.checked = on;
    i.addEventListener("change", () => (set(i.checked), make()));
    return h("label", { class: "check" }, i, label);
  };
  app.append(
    top(h("button", { class: "btn", type: "button", onclick: () => ((view = "main"), render()) }, "Back")),
    h(
      "div",
      { class: "sec" },
      out,
      h("div", { class: "row" }, lab, slider),
      cb("Digits", true, (v) => (digits = v)),
      cb("Symbols", true, (v) => (symbols = v)),
      h("div", { class: "row" }, h("button", { class: "btn btn-primary", type: "button", onclick: async () => navigator.clipboard.writeText(out.textContent || "") }, "Copy"), h("button", { class: "btn", type: "button", onclick: make }, "Another")),
    ),
  );
  make();
}

function renderSettings() {
  const s = st.settings;
  const save = (patch: Record<string, unknown>) => apply({ t: "settings", patch });
  const toggle = (label: string, on: boolean, key: string) => {
    const i = h("input", { type: "checkbox" }) as HTMLInputElement;
    i.checked = on;
    i.addEventListener("change", () => save({ [key]: i.checked }));
    return h("label", { class: "check" }, i, label);
  };
  const lock = h("select", { class: "input", "aria-label": "Lock after" }) as HTMLSelectElement;
  for (const [m, label] of [[15, "15 minutes"], [60, "1 hour"], [240, "4 hours"], [720, "12 hours"], [1440, "1 day"], [0, "Only when Chrome quits"]] as const) {
    const o = h("option", { value: String(m) }, label) as HTMLOptionElement;
    o.selected = s.lockMinutes === m;
    lock.append(o);
  }
  lock.addEventListener("change", () => save({ lockMinutes: Number(lock.value) }));
  app.append(
    top(h("button", { class: "btn", type: "button", onclick: () => ((view = "main"), render()) }, "Back")),
    h(
      "div",
      { class: "sec" },
      toggle("Fill on page load when the account is certain", s.autofill, "autofill"),
      h("label", { class: "check" }, h("span", { class: "grow" }, "Lock after not using it for"), lock),
      toggle("Lock when the Mac locks or sleeps", s.lockOnSleep, "lockOnSleep"),
      toggle(`Chrome's own password saving (${st.chromeSaving === "off" ? "off, so the two never fight" : st.chromeSaving})`, st.chromeSaving === "on", "chromeSaving"),
    ),
    h(
      "div",
      { class: "sec" },
      h("div", { class: "muted" }, s.neverSave.length ? "Never offer saving on:" : "Never-save list is empty."),
      ...s.neverSave.map((d) => h("div", { class: "row" }, h("span", { class: "grow ell" }, d), h("button", { class: "btn", type: "button", onclick: () => save({ neverSave: s.neverSave.filter((x) => x !== d) }) }, "Remove"))),
    ),
    h(
      "div",
      { class: "sec" },
      h("div", { class: "muted" }, `${st.deviceName || "This browser"} · ${st.owner || ""} · version ${st.version}${st.pending ? ` · ${st.pending} waiting to sync` : ""}`),
      h("div", { class: "row" }, h("button", { class: "btn", type: "button", onclick: () => apply({ t: "sync" }) }, "Sync now"), h("button", { class: "btn", type: "button", onclick: async () => {
        if (!confirm("Disconnect this browser? Its copy of the vault is removed; the vault itself stays.")) return;
        view = "main";
        await apply({ t: "unpair" });
      } }, "Disconnect")),
    ),
  );
}

(async () => {
  st = await ask<State>({ t: "state" });
  if (st.error) return void app.append(h("div", { class: "sec err" }, st.error));
  render();
})();
