// The account menu, an extension iframe under the login field. The page can't read
// it. Its nonce (in the address) names one menu the background opened for one tab + frame + field.
import { ask, h, letter, reallyShowing } from "./dom.ts";

const nonce = location.hash.slice(1);
const app = document.getElementById("app")!;
interface Entry {
  id: string;
  title: string;
  username: string;
  hasTotp: boolean;
}
interface Data {
  locked?: boolean;
  owner?: string;
  host?: string;
  step?: string;
  why?: string;
  seen?: string;
  suggested?: string;
  insecure?: boolean;
  otherSite?: string;
  generate?: boolean;
  entries?: Entry[];
  error?: string;
}
let data: Data = {};
let filter = "";
let sel = 0;
let shown: Entry[] = [];
/** What the arrow keys move through: the generate row (when there is one) then the accounts. */
const rowCount = () => shown.length + (data.generate ? 1 : 0);
const entryAt = (i: number) => shown[i - (data.generate ? 1 : 0)];

const size = () => ask({ t: "menu-size", nonce, h: Math.ceil(app.getBoundingClientRect().height) + 2 });
const close = (focus = true) => ask({ t: "menu-close", nonce, focus });

let confirmFor = "";
async function pick(id: string, field?: string) {
  if (!reallyShowing()) return note("This page hides the list. Use the toolbar button to fill instead.");
  const r = await ask<{ confirm?: boolean }>({ t: "menu-pick", nonce, id, field, confirm: confirmFor === id });
  if (r.confirm) {
    confirmFor = id;
    return note(data.insecure ? "Not a secure page. Press the account again to fill anyway." : `This form belongs to ${data.host} inside ${data.otherSite}. Press the account again to fill anyway.`);
  }
  if (r.error) return note(r.error);
}
function note(text: string) {
  app.querySelector(".note.err")?.remove();
  app.insertBefore(h("div", { class: "note err" }, text), app.children[1] || null);
  size();
}

function render() {
  app.textContent = "";
  app.append(
    h("div", { class: "head" }, h("span", { class: "grow muted ell" }, `Passwords${data.host ? ` · ${data.host}` : ""}`), h("button", { class: "icon-btn", type: "button", "aria-label": "Close", title: "Close", onclick: () => close() }, "×")),
  );
  if (data.error) {
    app.append(h("div", { class: "empty err" }, data.error));
    return size();
  }
  if (data.locked) {
    const input = h("input", { class: "input", type: "password", placeholder: "Master password", "aria-label": "Master password", autocomplete: "off" }) as HTMLInputElement;
    const err = h("div", { class: "err" });
    const go = async () => {
      if (!input.value) return;
      btn.setAttribute("disabled", "");
      err.textContent = "";
      const r = (await ask<Data>({ t: "menu-unlock", nonce, password: input.value })) as Data;
      input.value = "";
      btn.removeAttribute("disabled");
      if (r.error) {
        err.textContent = r.error;
        size();
        return input.focus();
      }
      data = r;
      render();
    };
    const btn = h("button", { class: "btn btn-primary", type: "button", onclick: go }, "Unlock");
    input.addEventListener("keydown", (e) => e.key === "Enter" && go());
    app.append(h("div", { class: "unlock" }, h("div", { class: "muted" }, data.owner ? `Unlock the vault of ${data.owner}` : "Unlock the vault"), input, err, h("div", { class: "row" }, btn)));
    size();
    setTimeout(() => input.focus(), 30);
    return;
  }
  if (data.otherSite) app.append(h("div", { class: "note warn" }, `This form is inside ${data.otherSite}. Fill only if you trust it.`));
  if (data.insecure) app.append(h("div", { class: "note warn" }, "This page is not secure (http). Fill only if you must."));
  const q = filter.trim().toLowerCase();
  const all = data.entries || [];
  shown = q && data.step === "username" ? all.filter((e) => `${e.title} ${e.username}`.toLowerCase().includes(q)) : all;
  if (data.why && (data.seen || all.length > 1)) app.append(h("div", { class: "note muted" }, data.why));
  const list = h("div", { class: "list" });
  if (data.generate)
    list.append(
      h(
        "button",
        { class: "item", type: "button", role: "option", "aria-selected": sel === 0 ? "true" : "false", onclick: () => ask({ t: "menu-generate", nonce }) },
        h("span", { class: "tile" }, "+"),
        h("span", { class: "grow" }, h("div", { class: "t" }, "Suggest a strong password"), h("div", { class: "u" }, "20 characters, saved when you submit")),
      ),
    );
  sel = Math.min(sel, Math.max(0, rowCount() - 1));
  shown.forEach((e, j) => {
    const i = j + (data.generate ? 1 : 0);
    const totp = data.step === "totp";
    list.append(
      h(
        "button",
        { class: "item", type: "button", role: "option", "aria-selected": i === sel ? "true" : "false", onclick: () => pick(e.id, totp ? "totp" : undefined), onmouseenter: () => ((sel = i), mark()) },
        h("span", { class: "tile" }, letter(e.title)),
        h("span", { class: "grow" }, h("div", { class: "t" }, totp ? `Code for ${e.username || e.title}` : e.username || e.title), h("div", { class: "u" }, totp ? e.title : e.title)),
      ),
    );
  });
  if (!shown.length && !data.generate) list.append(h("div", { class: "empty muted" }, q ? `No saved login matches "${filter}".` : `No saved login for ${data.host}.`));
  app.append(list);
  size();
}
function mark() {
  app.querySelectorAll(".list .item[role=option]").forEach((b, i) => b.setAttribute("aria-selected", i === sel ? "true" : "false"));
  (app.querySelectorAll(".list .item")[sel] as HTMLElement | undefined)?.scrollIntoView({ block: "nearest" });
}
function enter() {
  if (!rowCount()) return close();
  if (data.generate && sel === 0) return void ask({ t: "menu-generate", nonce });
  const e = entryAt(sel);
  if (e) pick(e.id, data.step === "totp" ? "totp" : undefined);
}

// keys and typing in the page's field arrive through the background (the field keeps the focus)
chrome.runtime.onMessage.addListener((m: { t?: string; nonce?: string; event?: { key?: string; filter?: string } }) => {
  if (m?.t !== "menu-event" || m.nonce !== nonce || !m.event) return;
  if (typeof m.event.filter === "string") {
    filter = m.event.filter;
    sel = 0;
    render();
  } else if (m.event.key === "ArrowDown") {
    sel = Math.max(0, Math.min(sel + 1, rowCount() - 1));
    mark();
  } else if (m.event.key === "ArrowUp") {
    sel = Math.max(sel - 1, 0);
    mark();
  } else if (m.event.key === "Enter") enter();
});
document.addEventListener("keydown", (e) => {
  if (e.key === "Escape") close();
});

(async () => {
  data = (await ask<Data>({ t: "menu-data", nonce })) as Data;
  if (data.suggested && data.entries) sel = Math.max(0, data.entries.findIndex((e) => e.id === data.suggested)) + (data.generate ? 1 : 0);
  render();
})();
