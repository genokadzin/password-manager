// The content script. Runs in every web page frame. It never sees the vault: it finds
// the login fields, tells the background what step this is (email first, password, both, one-time code) and which
// account names the page itself shows, and fills what the background sends back. The account list is an extension iframe
// (menu.html) the page can't read. Only visible fields are ever filled, and a password only goes into a password field.
type Step = "password" | "username" | "both" | "totp";

const DOC_ID = Math.random().toString(36).slice(2) + Date.now().toString(36);
const TOP = window === window.top;

// ---------- finding the fields ----------

const USER_RE = /user|login|e-?mail|account|identifier|ident|uname|signin|log-?in|phone|mobile|benutzer|courriel|почта|логин/i;
const NOT_USER_RE = /search|query|captcha|coupon|promo|voucher|zip|postal|card|cvc|cvv|amount|qty|quantity|first.?name|last.?name|full.?name|address|city|company|subject|message|comment|newsletter|subscribe/i;
const TOTP_RE = /otp|totp|2fa|mfa|one.?time|verification.?code|verify.?code|auth.?code|security.?code|passcode|two.?factor|token|pin.?code|smscode|tfa|^code$|[-_]code$/i;
const NEW_RE = /new|confirm|repeat|retype|again|signup|sign-up|register|create|verify.?pass/i;
const NEXT_RE = /^(next|continue|sign in|log in|login|log on|weiter|suivant|siguiente|avanti|далее|войти|продолжить)\b/i;
// a login page: one whole part of the address ("/ap/signin", "/v3/signin/identifier"), never "authors" or "accounting"
const LOGIN_PART_RE = /^(login|log-in|logon|signin|sign-in|sign_in|auth|authenticate|authorize|oauth|account|accounts|identifier|sso|session|sessions|challenge|ap|u)$/i;
const LOGIN_TITLE_RE = /\b(log ?in|sign ?in|log on|anmelden|connexion|iniciar sesi[oó]n|вход|войти)\b/i;

function attrs(el: HTMLInputElement, withClass = true): string {
  const label = el.labels?.[0]?.textContent || "";
  return [el.name, el.id, withClass ? el.className : "", el.placeholder, el.getAttribute("aria-label"), el.getAttribute("autocomplete"), el.getAttribute("data-testid"), label].filter(Boolean).join(" ");
}
/** The words that can say "not a login box": no class names (Tailwind "opacity", "webkit-search"), no example emails
 *  ("name@company.com"), and "email address" is an email box, not a postal address. */
function notUserText(el: HTMLInputElement): string {
  return attrs(el, false).replace(/\S+@\S+/g, " ").replace(/e-?mail\s*address(es)?/gi, "email");
}

function visible(el: Element): boolean {
  const r = el.getBoundingClientRect();
  if (r.width < 12 || r.height < 10) return false; // a few pixels = a trap field, not a real one
  if (r.right < -100 || r.bottom < -100 || r.left > (innerWidth || 10000) + 2000) return false;
  const check = (el as HTMLElement).checkVisibility;
  if (check && !check.call(el, { opacityProperty: true, visibilityProperty: true })) return false;
  const cs = getComputedStyle(el);
  if (cs.visibility === "hidden" || cs.display === "none" || Number(cs.opacity) < 0.1) return false;
  // a parent that clips (overflow hidden, 0 px tall, or not over the field at all) hides it
  let p = el.parentElement;
  for (let i = 0; p && i < 15; i++, p = p.parentElement) {
    const ps = getComputedStyle(p);
    if (ps.overflow === "visible" && ps.overflowX === "visible" && ps.overflowY === "visible") continue;
    const pr = p.getBoundingClientRect();
    if (pr.width < 4 || pr.height < 4) return false;
    if (r.right <= pr.left || r.left >= pr.right || r.bottom <= pr.top || r.top >= pr.bottom) return false;
  }
  return true;
}

const wasPassword = new WeakSet<HTMLInputElement>();
function isPassword(el: HTMLInputElement): boolean {
  if (el.type === "password") {
    wasPassword.add(el);
    return true;
  }
  // a "show password" eye turns it into a text box: still a password field
  return wasPassword.has(el) && el.type === "text";
}

const TEXTY = new Set(["", "text", "email", "tel", "url"]);
function isTextual(el: HTMLInputElement) {
  return TEXTY.has(el.type) && !el.disabled && !el.readOnly && !isPassword(el);
}

function isTotp(el: HTMLInputElement): boolean {
  if (!isTextual(el) && el.type !== "number") return false;
  const ac = (el.getAttribute("autocomplete") || "").toLowerCase();
  if (ac.includes("one-time-code")) return true;
  if (ac.startsWith("cc-") || /card|cvv|cvc|csc|expir/i.test(attrs(el, false))) return false;
  const a = attrs(el);
  if (!TOTP_RE.test(a) || USER_RE.test(el.type === "email" ? "email" : "") || /e-?mail/i.test(a)) return false;
  const max = el.maxLength;
  return (max >= 4 && max <= 10) || el.inputMode === "numeric" || /code|otp|2fa|mfa/i.test(a);
}

function userScore(el: HTMLInputElement): number {
  if (!isTextual(el) || isTotp(el)) return 0;
  const a = attrs(el);
  const ac = (el.getAttribute("autocomplete") || "").toLowerCase();
  const strong = el.type === "email" || /\b(username|email)\b/.test(ac);
  if (el.type === "search" || el.closest('[role="search"]') || (!strong && NOT_USER_RE.test(notUserText(el)))) return 0;
  if (strong && /newsletter|subscribe/i.test(notUserText(el))) return 0;
  let s = 1;
  if (/\b(username|email)\b/.test(ac)) s += 6;
  if (el.type === "email") s += 4;
  if (USER_RE.test(a)) s += 3;
  if (el.type === "tel") s += 1;
  return s;
}

/** Every input of the page, also inside open shadow roots (web components). */
function allInputs(root: Document | ShadowRoot = document, out: HTMLInputElement[] = []): HTMLInputElement[] {
  root.querySelectorAll("input").forEach((i) => out.push(i));
  if (out.length < 400)
    root.querySelectorAll("*").forEach((el) => {
      const sr = (el as HTMLElement).shadowRoot;
      if (sr) allInputs(sr, out);
    });
  return out;
}

interface Ctx {
  step: Step;
  user?: HTMLInputElement;
  pass?: HTMLInputElement;
  news: HTMLInputElement[]; // new-password fields (sign up, change password)
  totp?: HTMLInputElement;
  root: Element | Document;
}

function rootOf(el: HTMLInputElement): Element | Document {
  return el.form || el.closest('form, [role="form"], dialog, [role="dialog"]') || document;
}

function before(a: Node, b: Node) {
  return !!(a.compareDocumentPosition(b) & Node.DOCUMENT_POSITION_FOLLOWING);
}

function isNewPassword(el: HTMLInputElement, peers: HTMLInputElement[]): boolean {
  const ac = (el.getAttribute("autocomplete") || "").toLowerCase();
  if (ac.includes("new-password")) return true;
  if (ac.includes("current-password")) return false;
  if (NEW_RE.test(attrs(el))) return true;
  return peers.length >= 2 && peers.indexOf(el) > 0; // the 2nd of 2 (repeat), the 2nd/3rd of 3 (change password)
}

const pageLooksLogin = () =>
  (location.pathname + "/" + location.hash.replace(/^#/, "")).split(/[/?#]/).some((part) => LOGIN_PART_RE.test(part)) || LOGIN_TITLE_RE.test(document.title);

function hasNextButton(root: Element | Document): boolean {
  const btns = (root as ParentNode).querySelectorAll('button, input[type="submit"], input[type="button"], [role="button"]');
  for (const b of btns) {
    // a form's own submit button counts even without words (Amazon's is an empty input)
    if (root instanceof HTMLFormElement && (b as HTMLButtonElement).type === "submit" && b.closest("form") === root && visible(b)) return true;
    const t = ((b as HTMLInputElement).value || b.textContent || b.getAttribute("aria-label") || "").trim();
    if (t && t.length < 40 && NEXT_RE.test(t) && visible(b)) return true;
  }
  return false;
}

/** The login on this page right now: the form with a visible password box, or an email-first step, or a code step. */
function findCtx(): Ctx | null {
  const inputs = allInputs().filter((i) => !i.hasAttribute("data-pw-ignore"));
  const vis = inputs.filter((i) => visible(i));
  const pw = vis.filter(isPassword);
  if (pw.length) {
    // the password box the person is in, else the first one
    const focused = pw.find((p) => p === deepActive()) || pw[0];
    const root = rootOf(focused);
    const peers = pw.filter((p) => rootOf(p) === root);
    const news = peers.filter((p) => isNewPassword(p, peers));
    const current = peers.find((p) => !news.includes(p));
    const target = current || focused;
    const users = vis.filter((i) => userScore(i) > 0 && (rootOf(i) === root || root === document) && before(i, target));
    const user = users.sort((a, b) => userScore(b) - userScore(a) || (before(a, b) ? 1 : -1))[0];
    if (!current) return { step: user ? "both" : "password", user, news, root }; // sign-up / new password only
    return { step: user ? "both" : "password", user, pass: current, news, root };
  }
  const totp = vis.find(isTotp);
  if (totp) return { step: "totp", totp, news: [], root: rootOf(totp) };
  // email first (Google, Microsoft, Apple, Amazon...): one strong username box + Next, or a login page
  const users = vis.filter((i) => userScore(i) >= 4).sort((a, b) => userScore(b) - userScore(a));
  for (const u of users) {
    const root = rootOf(u);
    const ac = (u.getAttribute("autocomplete") || "").toLowerCase();
    const textInputs = (root as ParentNode).querySelectorAll('input[type="text"], input[type="email"], input[type="tel"], input:not([type])');
    const small = [...textInputs].filter((x) => visible(x)).length <= 3;
    if (small && (/\busername\b/.test(ac) || hasNextButton(root) || pageLooksLogin())) return { step: "username", user: u, news: [], root };
  }
  return null;
}

function deepActive(): Element | null {
  let a: Element | null = document.activeElement;
  while (a && (a as HTMLElement).shadowRoot?.activeElement) a = (a as HTMLElement).shadowRoot!.activeElement;
  return a;
}

const EMAIL_RE = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,24}/g;

/** Account names this page shows next to the password box (Google's account chip, a hidden or read-only username). */
function hintsFor(ctx: Ctx): string[] {
  const out = new Set<string>();
  // hidden / read-only username fields of this form (many sites keep the step-1 value there)
  for (const i of allInputs()) {
    if (!(i.form === ctx.root || (ctx.root as Node).contains?.(i)) || i === ctx.user || isPassword(i) || !i.value || i.value.length > 200) continue;
    const ac = (i.getAttribute("autocomplete") || "").toLowerCase();
    const named = /^(identifier|username|email|login|user|loginfmt|account|hiddenIdentifier)$/i.test(i.name);
    if ((i.type === "hidden" || i.readOnly || i.disabled || !visible(i)) && (/\b(username|email)\b/.test(ac) || named || i.type === "email")) out.add(i.value.trim());
  }
  // data attributes sites use for the chosen account
  for (const el of document.querySelectorAll("[data-email], [data-identifier], #profileIdentifier, [data-profile-identifier], #displayName, [data-testid='identifier']")) {
    const v = (el.getAttribute("data-email") || el.getAttribute("data-identifier") || el.textContent || "").trim();
    if (v && v.length < 200 && visible(el)) out.add(v);
  }
  // an email written right next to the password box (the nearest small part of the page)
  let node: Element | null = ctx.pass || ctx.totp || null;
  for (let i = 0; node && i < 8; i++) {
    if (node === ctx.root) break; // the form itself was the last place to look (a footer's support email is not the account)
    node = node.parentElement;
    if (!node) break;
    const text = (node as HTMLElement).innerText || "";
    if (text.length > 3000) break;
    for (const m of text.match(EMAIL_RE) || []) out.add(m);
    if (out.size) break;
  }
  return [...out].filter((h) => h.length >= 3).slice(0, 10);
}

// ---------- the overlay: the icon in the field and the account menu ----------

let host: HTMLElement | null = null;
let shadow: ShadowRoot | null = null;
function overlay(): ShadowRoot {
  if (shadow && host?.isConnected) return shadow;
  host = document.createElement("os-passwords");
  host.style.cssText = "all:initial;position:fixed;top:0;left:0;width:0;height:0;overflow:visible;margin:0;padding:0;border:0;background:transparent;z-index:2147483647;";
  shadow = host.attachShadow({ mode: "closed" });
  const style = document.createElement("style");
  style.textContent = `
    .icon{position:absolute;width:22px;height:22px;border-radius:4px;border:0;padding:0;cursor:pointer;background:#0078D4;
      display:flex;align-items:center;justify-content:center;box-shadow:0 1px 3px rgba(0,0,0,.25);opacity:.92}
    .icon:hover{opacity:1}
    .icon svg{width:14px;height:14px}
    iframe{position:absolute;border:0;border-radius:6px;box-shadow:0 8px 28px rgba(0,0,0,.28);background:transparent;color-scheme:normal}
    .save{position:fixed;top:12px;right:12px;width:364px;height:150px;box-shadow:none;border-radius:0}`;
  shadow.appendChild(style);
  (document.documentElement || document.body).appendChild(host);
  toTop();
  return shadow;
}
/** A field inside an open modal <dialog>: everything outside it is inert (can't be clicked), so our layer moves into
 *  that dialog; otherwise it sits at the end of the page. */
function homeFor(field: Element | null) {
  if (!host) return;
  const dlg = field?.closest("dialog[open]") as HTMLDialogElement | null;
  const parent: Element = dlg && dlg.matches(":modal") ? dlg : document.documentElement;
  if (host.parentElement !== parent) parent.appendChild(host);
  if (parent === document.documentElement) toTop();
}
/** Into the browser's top layer, above a popup layer of the page (again on every open: the newest is on top). */
function toTop() {
  const h = host as HTMLElement & { showPopover?: () => void; hidePopover?: () => void };
  if (!h?.showPopover) return;
  try {
    if (!h.hasAttribute("popover")) h.setAttribute("popover", "manual");
    if (h.matches(":popover-open")) h.hidePopover!();
    h.showPopover();
  } catch {
    /* an old browser: stays a normal layer */
  }
}

const KEY_SVG = '<svg viewBox="0 0 24 24" fill="none" stroke="#fff" stroke-width="2.2" stroke-linecap="square"><circle cx="8" cy="15" r="4.5"/><path d="M11.2 11.8L20 3M16.5 6.5l2.5 2.5M14 9l2 2"/></svg>';

let icon: HTMLButtonElement | null = null;
let iconFor: HTMLInputElement | null = null;
let menu: { frame: HTMLIFrameElement; field: HTMLInputElement; nonce: string; nav: boolean; at: number } | null = null;

function place(el: HTMLElement, field: HTMLInputElement, below: boolean, width?: number) {
  const r = field.getBoundingClientRect();
  const sx = 0; // the layer is fixed to the screen
  const sy = 0;
  if (below) {
    const w = width ?? Math.max(300, Math.min(400, r.width));
    let left = r.left + sx;
    if (r.left + w > innerWidth - 8) left = Math.max(8, innerWidth - w - 8) + sx;
    el.style.left = `${left}px`;
    el.style.top = `${r.bottom + sy + 4}px`;
    el.style.width = `${w}px`;
  } else {
    el.style.left = `${r.right + sx - 28}px`;
    el.style.top = `${r.top + sy + (r.height - 22) / 2}px`;
  }
}

function showIcon(field: HTMLInputElement) {
  const root = overlay();
  if (!icon) {
    icon = document.createElement("button");
    icon.className = "icon";
    icon.type = "button";
    icon.tabIndex = -1;
    icon.title = "Passwords";
    icon.innerHTML = KEY_SVG;
    icon.addEventListener("mousedown", (e) => e.preventDefault()); // keep the focus in the field
    icon.addEventListener("click", (e) => {
      e.preventDefault();
      e.stopPropagation();
      if (!e.isTrusted) return;
      if (menu) closeMenu();
      else if (iconFor) openMenu(iconFor);
    });
    root.appendChild(icon);
  }
  iconFor = field;
  homeFor(field);
  icon.style.display = "flex";
  place(icon, field, false);
}
function hideIcon() {
  if (icon) icon.style.display = "none";
  iconFor = null;
}

async function openMenu(field: HTMLInputElement) {
  const ctx = findCtx();
  if (!ctx) return;
  const asTotp = field === ctx.totp;
  const res = (await send({ t: "menu", step: asTotp ? "totp" : ctx.step, hints: ctx.step === "password" || ctx.step === "totp" ? hintsFor(ctx) : [], typed: ctx.user?.value || "", newPassword: ctx.news.includes(field) && !ctx.pass ? true : ctx.news.includes(field), totpField: !!ctx.totp })) as { nonce?: string } | null;
  if (!res?.nonce) return;
  closeMenu();
  const frame = document.createElement("iframe");
  frame.src = chrome.runtime.getURL(`menu.html#${res.nonce}`);
  frame.style.height = "64px";
  frame.setAttribute("allowtransparency", "true");
  overlay().appendChild(frame);
  homeFor(field);
  place(frame, field, true);
  menu = { frame, field, nonce: res.nonce, nav: false, at: Date.now() };
}
function closeMenu() {
  menu?.frame.remove();
  menu = null;
}

// keep the icon and the menu on their field while the page scrolls or moves
let raf = 0;
function follow() {
  cancelAnimationFrame(raf);
  raf = requestAnimationFrame(() => {
    if (iconFor) iconFor.isConnected && visible(iconFor) ? place(icon!, iconFor, false) : hideIcon();
    if (menu) menu.field.isConnected && visible(menu.field) ? place(menu.frame, menu.field, true) : closeMenu();
  });
}
addEventListener("scroll", follow, { capture: true, passive: true });
addEventListener("resize", follow, { passive: true });

let saveAt = 0;
/** Our iframe is on screen, not see-through, not covered, and has been there for half a second. */
function showing(f: HTMLIFrameElement, since: number): boolean {
  if (!f.isConnected || Date.now() - since < 450) return false;
  for (let el: Element | null = host; el; el = el.parentElement) {
    const cs = getComputedStyle(el);
    if (Number(cs.opacity) < 0.95 || cs.visibility === "hidden" || cs.display === "none" || (cs.filter && cs.filter !== "none")) return false;
  }
  const r = f.getBoundingClientRect();
  if (r.width < 100 || r.height < 30 || r.bottom < 0 || r.right < 0 || r.top > innerHeight || r.left > innerWidth) return false;
  const x = Math.min(innerWidth - 1, Math.max(0, r.left + r.width / 2));
  const y = Math.min(innerHeight - 1, Math.max(0, r.top + Math.min(r.height / 2, 40)));
  return document.elementFromPoint(x, y) === host; // anything of the page on top = not ours
}

// ---------- filling ----------

function setValue(el: HTMLInputElement, value: string) {
  if (!visible(el)) return false;
  el.focus({ preventScroll: true });
  el.dispatchEvent(new KeyboardEvent("keydown", { bubbles: true, key: "Unidentified" }));
  const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")!.set!;
  setter.call(el, value);
  el.dispatchEvent(new InputEvent("input", { bubbles: true, inputType: "insertReplacementText", data: value }));
  el.dispatchEvent(new KeyboardEvent("keyup", { bubbles: true, key: "Unidentified" }));
  el.dispatchEvent(new Event("change", { bubbles: true }));
  return true;
}

let generated = "";
const typedByHand = new WeakSet<HTMLInputElement>();
const autoFilled = new WeakSet<HTMLInputElement>();
document.addEventListener("input", (e) => e.isTrusted && e.target instanceof HTMLInputElement && typedByHand.add(e.target), true);

/** Fill on page load: only empty fields this page has not filled yet, nothing the person typed. A page whose start-up
 *  wipes the boxes (Supabase's sign-in) gets them again a moment later. */
function autoFill(p: { step: Step; username?: string; password?: string; totp?: string }) {
  const ctx = findCtx();
  if (!ctx) return;
  const pairs: [HTMLInputElement | undefined, string | undefined][] = [
    [p.step === "username" || p.step === "both" ? ctx.user : undefined, p.username],
    [(p.step === "password" || p.step === "both") && ctx.pass && isPassword(ctx.pass) ? ctx.pass : undefined, p.password],
    [p.step === "totp" ? ctx.totp : undefined, p.totp],
  ];
  const done: [HTMLInputElement, string][] = [];
  for (const [f, v] of pairs) {
    if (!f || v === undefined || autoFilled.has(f) || typedByHand.has(f) || f.value) continue;
    if (setValue(f, v)) {
      autoFilled.add(f);
      done.push([f, v]);
    }
  }
  for (const ms of [700, 2000])
    setTimeout(() => {
      for (const [f, v] of done) if (f.isConnected && !f.value && !typedByHand.has(f)) setValue(f, v);
    }, ms);
}

function fill(p: { step: string; username?: string; password?: string; totp?: string; generated?: boolean }) {
  const ctx = findCtx();
  if (!ctx) return false;
  let did = false;
  if (p.step === "new") {
    const targets = ctx.news.length ? ctx.news : ctx.pass ? [ctx.pass] : [];
    for (const f of targets) did = setValue(f, p.password || "") || did;
    if (p.generated && did) generated = p.password || "";
    return did;
  }
  if (p.username !== undefined && ctx.user && (p.step === "username" || p.step === "both" || p.step === "any")) did = setValue(ctx.user, p.username) || did;
  if (p.password !== undefined && ctx.pass && isPassword(ctx.pass) && (p.step === "password" || p.step === "both" || p.step === "any")) did = setValue(ctx.pass, p.password) || did;
  if (p.totp && ctx.totp && (p.step === "totp" || p.step === "any")) did = setValue(ctx.totp, p.totp) || did;
  if (did) filledDoc = true;
  return did;
}
let filledDoc = false;

// ---------- talking to the background ----------

function send(msg: Record<string, unknown>): Promise<unknown> {
  return new Promise((resolve) => {
    try {
      chrome.runtime.sendMessage(msg, (r) => {
        void chrome.runtime.lastError;
        resolve(r ?? null);
      });
    } catch {
      resolve(null); // the extension was reloaded: this old content script is orphaned
    }
  });
}

interface ScanAnswer {
  paired?: boolean;
  ignore?: boolean;
  locked?: boolean;
  count?: number;
  ask?: boolean;
  generate?: boolean;
  fill?: { step: Step; username?: string; password?: string; totp?: string } | null;
}

let last: { sig: string; answer: ScanAnswer | null } = { sig: "", answer: null };
const autoOpened = new WeakSet<HTMLInputElement>();
let scanning = false;

function sigOf(ctx: Ctx | null) {
  if (!ctx) return "";
  // never the type: a "show password" eye flips it, and that is not a new form (it would fill again over the typing)
  const id = (el?: HTMLInputElement) => (el ? `${el.name}|${el.id}` : "-");
  return [ctx.step, id(ctx.user), id(ctx.pass), id(ctx.totp), ctx.news.length, location.href].join("/");
}

async function scan() {
  if (scanning) return;
  scanning = true;
  try {
    const ctx = findCtx();
    const sig = sigOf(ctx);
    if (!ctx || sig === last.sig) return;
    last = { sig, answer: null };
    const answer = (await send({
      t: "scan",
      step: ctx.step,
      hints: ctx.step === "password" || ctx.step === "totp" ? hintsFor(ctx) : [],
      typed: ctx.user?.value || "",
      newPassword: ctx.news.length > 0 && !ctx.pass,
      totpField: !!ctx.totp,
      docId: DOC_ID,
    })) as ScanAnswer | null;
    if (last.sig !== sig) return;
    last.answer = answer;
    if (!answer?.paired || answer.ignore) return;
    if (answer.fill) autoFill(answer.fill);
    // the focused field of this form shows its icon (and the menu when there is a choice to make)
    const f = deepActive();
    if (f instanceof HTMLInputElement && [ctx.user, ctx.pass, ctx.totp, ...ctx.news].includes(f)) onFieldFocus(f);
  } finally {
    scanning = false;
  }
}

function onFieldFocus(field: HTMLInputElement) {
  const a = last.answer;
  if (!a?.paired || a.ignore) return;
  showIcon(field);
  // a choice to make, nothing typed yet: open the list at once (LastPass habit), once per field
  if (!a.locked && (a.ask || a.generate) && !field.value && !autoOpened.has(field) && !menu) {
    autoOpened.add(field);
    openMenu(field);
  }
}

let timer: ReturnType<typeof setTimeout> | null = null;
function soon(ms = 250) {
  if (timer) clearTimeout(timer);
  timer = setTimeout(() => ((timer = null), scan().catch(() => {})), ms);
}
/** From page changes: at most one scan per 300 ms, and a busy page can't keep pushing it away. */
function soonThrottled() {
  if (!timer) timer = setTimeout(() => ((timer = null), scan().catch(() => {})), 300);
}

// ---------- events ----------

document.addEventListener(
  "focusin",
  (e) => {
    const t = (e.composedPath()[0] || e.target) as Element;
    if (!(t instanceof HTMLInputElement)) return;
    const ctx = findCtx();
    if (!ctx || ![ctx.user, ctx.pass, ctx.totp, ...ctx.news].includes(t)) {
      if (iconFor && iconFor !== t) hideIcon();
      return;
    }
    if (sigOf(ctx) !== last.sig) soon(0);
    else onFieldFocus(t);
  },
  true,
);

document.addEventListener(
  "focusout",
  () => {
    setTimeout(() => {
      const a = deepActive();
      if (!menu && iconFor && a !== iconFor) hideIcon();
    }, 150);
  },
  true,
);

// type in the field = filter the menu; arrows + Enter pick; Escape closes
document.addEventListener(
  "keydown",
  (e) => {
    // only real key presses: a page script must never be able to steer the list (ArrowDown + Enter = a fill it reads)
    if (!e.isTrusted || !menu || deepActive() !== menu.field) return;
    if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      menu.nav = true;
      e.preventDefault();
      send({ t: "relay", nonce: menu.nonce, event: { key: e.key } });
    } else if (e.key === "Enter" && menu.nav) {
      e.preventDefault();
      e.stopPropagation();
      send({ t: "relay", nonce: menu.nonce, event: { key: "Enter" } });
    } else if (e.key === "Escape") {
      closeMenu();
    }
  },
  true,
);
document.addEventListener(
  "input",
  (e) => {
    if (menu && e.target === menu.field && e.isTrusted) send({ t: "relay", nonce: menu.nonce, event: { filter: menu.field.value } });
  },
  true,
);
document.addEventListener(
  "mousedown",
  (e) => {
    if (menu && e.isTrusted && !e.composedPath().includes(host as EventTarget) && e.target !== menu.field) closeMenu();
  },
  true,
);

// a submit: remember the login (to offer saving it), or the account name of an email-first step
function captured(trigger: Element | null) {
  const ctx = findCtx();
  if (!ctx) return;
  if (trigger && ctx.root !== document && !(ctx.root as Node).contains(trigger) && !(trigger as HTMLFormElement).contains?.(ctx.pass || ctx.user || null)) return;
  const password = (ctx.pass && ctx.pass.value) || (ctx.news[0] && ctx.news[0].value) || "";
  const username = ctx.user?.value || (ctx.step === "password" ? hintsFor(ctx)[0] || "" : "");
  if (password) {
    send({ t: "submit", username, password, docId: DOC_ID, generated: !!generated && password === generated });
    afterSubmit();
  } else if (ctx.step === "username" && username) {
    send({ t: "username-step", username });
  }
}

let afterTimers: ReturnType<typeof setTimeout>[] = [];
function afterSubmit() {
  afterTimers.forEach(clearTimeout);
  // a page that does not reload (a single-page app): look again in a moment
  afterTimers = [1500, 4000].map((ms) =>
    setTimeout(() => {
      const ctx = findCtx();
      const still = !!ctx && (ctx.step === "password" || ctx.step === "both") && !!ctx.pass;
      if (TOP) send({ t: "after", step: ctx?.step ?? null, docId: DOC_ID, stillThere: still });
    }, ms),
  );
}

document.addEventListener("submit", (e) => e.isTrusted && captured(e.target as Element), true);
document.addEventListener(
  "click",
  (e) => {
    if (!e.isTrusted) return;
    const b = (e.target as Element)?.closest?.('button, input[type="submit"], input[type="button"], [role="button"], a');
    if (!b) return;
    const text = ((b as HTMLInputElement).value || b.textContent || b.getAttribute("aria-label") || "").trim();
    if ((b as HTMLButtonElement).type === "submit" || (text.length < 40 && NEXT_RE.test(text))) captured(b);
  },
  true,
);
document.addEventListener(
  "keydown",
  (e) => {
    if (e.key !== "Enter" || !e.isTrusted || menu?.nav) return;
    const t = deepActive();
    if (t instanceof HTMLInputElement) captured(t);
  },
  true,
);

// ---------- messages from the background ----------

chrome.runtime.onMessage.addListener((msg: { t: string } & Record<string, unknown>, _sender, reply) => {
  switch (msg.t) {
    case "fill": {
      const ok = fill(msg as unknown as Parameters<typeof fill>[0]);
      closeMenu();
      reply({ ok });
      break;
    }
    case "menu-close":
      closeMenu();
      if (msg.focus && iconFor) iconFor.focus();
      break;
    case "menu-size":
      if (menu) menu.frame.style.height = `${Math.max(40, Math.min(420, Number(msg.h) || 0))}px`;
      break;
    case "save-prompt": {
      if (!TOP) break;
      overlay().querySelector("iframe.save")?.remove();
      const f = document.createElement("iframe");
      f.className = "save";
      f.src = chrome.runtime.getURL(`save.html#${String(msg.nonce)}`);
      saveAt = Date.now();
      overlay().appendChild(f);
      setTimeout(() => f.isConnected && f.remove(), 60_000);
      break;
    }
    case "overlay-check": {
      // is our list / bar really showing? (a page can hide it with CSS to trick a click into it)
      const f = msg.which === "save" ? (overlay().querySelector("iframe.save") as HTMLIFrameElement | null) : menu?.frame ?? null;
      reply({ ok: !!f && showing(f, msg.which === "save" ? saveAt : menu?.at ?? 0) });
      return false;
    }
    case "save-close":
      overlay().querySelector("iframe.save")?.remove();
      break;
    case "shortcut": {
      if (!document.hasFocus()) break;
      const ctx = findCtx();
      if (!ctx) break;
      const a = deepActive();
      const f = a instanceof HTMLInputElement && [ctx.user, ctx.pass, ctx.totp].includes(a) ? a : ctx.user || ctx.pass || ctx.totp;
      if (f) {
        f.focus();
        showIcon(f);
        openMenu(f);
      }
      break;
    }
  }
  return false;
});

// ---------- start ----------

new MutationObserver(() => soonThrottled()).observe(document.documentElement, { childList: true, subtree: true, attributes: true, attributeFilter: ["type", "style", "class", "hidden", "aria-hidden"] });
soon(50);
// a new page after a login form was sent: the background decides whether to offer saving it
if (TOP)
  setTimeout(() => {
    if (afterTimers.length) return; // a submit on this page already: its own checks decide
    const ctx = findCtx();
    send({ t: "after", step: ctx?.step ?? null, docId: DOC_ID, stillThere: false });
  }, 900);
void filledDoc;
