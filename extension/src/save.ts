// "Save this login?" / "Update the password?" bar, an extension iframe at the top right of the page.
import { ask, h, reallyShowing } from "./dom.ts";

const nonce = location.hash.slice(1);
const app = document.getElementById("app")!;

(async () => {
  const d = await ask<{ kind: string; host: string; username: string; generated: boolean }>({ t: "save-data", nonce });
  if (d.error) return void ask({ t: "save-do", nonce, action: "dismiss" });
  const user = h("input", { class: "input", value: d.username, "aria-label": "Username", placeholder: "Username" }) as HTMLInputElement;
  const err = h("div", { class: "err" });
  const act = async (action: string) => {
    if (action === "save" && !reallyShowing()) return void (err.textContent = "Not yet: press again in a moment.");
    const r = await ask({ t: "save-do", nonce, action, username: user.value });
    if (r.error) err.textContent = r.error;
  };
  app.append(
    h("div", { class: "row" }, h("b", { class: "grow ell" }, d.kind === "update" ? `Update the password for ${d.host}?` : `Save this login for ${d.host}?`), h("button", { class: "icon-btn", type: "button", "aria-label": "Close", onclick: () => act("dismiss") }, "×")),
    user,
    err,
    h(
      "div",
      { class: "acts" },
      h("button", { class: "btn btn-primary", type: "button", onclick: () => act("save") }, d.kind === "update" ? "Update" : "Save"),
      h("button", { class: "btn", type: "button", onclick: () => act("dismiss") }, "Not now"),
      d.kind === "new" ? h("button", { class: "btn never", type: "button", onclick: () => act("never") }, "Never here") : null,
    ),
  );
})();
