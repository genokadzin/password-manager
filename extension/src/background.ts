// The extension's background. It is the only part that ever holds the vault key and
// the opened items. Content scripts (in web pages) get a password only at the moment of a fill, only for the frame it
// goes into, and only when that frame's real address (Chrome's sender.url, not what the page says) belongs to the login.
// The list of accounts is shown in an extension iframe the page can't read.
import * as C from "../../lib/passwords/crypto.ts";
import { cleanItem, generatePassword, hostOf, matchesQuery, titleOf, withEdit, type Item } from "../../lib/passwords/items.ts";
import { decide, insecureFor, matchScore, sameLogin, sameUser, secureSite, siteOf, SESSION_MS, type Candidate, type Site, type Step } from "../../lib/passwords/match.ts";
import { base32Decode, codesAt, parseKeyInput } from "../../lib/twofa.ts";

const VERSION = chrome.runtime.getManifest().version;
// Your web app's address, written in at build time from extension/config.json (npm run extension:setup).
declare const __SITE__: string;
const PROD = __SITE__;

// ---------- storage ----------

interface Settings {
  autofill: boolean; // fill on page load when the account is certain
  lockMinutes: number; // lock after this long without using the extension (0 = only when Chrome quits)
  lockOnSleep: boolean; // lock when the Mac locks or sleeps
  neverSave: string[]; // sites (registrable domains) never to offer saving on
  dev: boolean; // allow pairing from localhost (tests only)
}
const DEFAULTS: Settings = { autofill: true, lockMinutes: 480, lockOnSleep: true, neverSave: [], dev: false };

interface Local {
  server?: string;
  token?: string;
  deviceId?: string;
  deviceName?: string;
  owner?: string;
  secretKey?: string;
  kdf?: C.Kdf;
  wrapped?: string;
  revision?: number;
  items?: Record<string, { data: string; revision: number }>;
  pending?: Record<string, { data: string; deleted: boolean }>;
  settings?: Partial<Settings>;
  lastSync?: number;
  syncError?: string;
}

// Everything of the vault lives in the extension's own IndexedDB: chrome.storage.local is readable by content scripts,
// so a compromised web page renderer could take the Secret Key + the token + the sealed vault from there. Only the
// settings stay in chrome.storage.local (nothing secret in them).
const DB_NAME = "os-passwords";
let dbp: Promise<IDBDatabase> | null = null;
function db(): Promise<IDBDatabase> {
  if (!dbp)
    dbp = new Promise((resolve, reject) => {
      const r = indexedDB.open(DB_NAME, 1);
      r.onupgradeneeded = () => r.result.createObjectStore("kv");
      r.onsuccess = () => resolve(r.result);
      r.onerror = () => reject(r.error);
    });
  return dbp;
}
function tx<T>(mode: IDBTransactionMode, run: (s: IDBObjectStore) => IDBRequest<T> | void): Promise<T | undefined> {
  return db().then(
    (d) =>
      new Promise((resolve, reject) => {
        const t = d.transaction("kv", mode);
        const req = run(t.objectStore("kv"));
        t.oncomplete = () => resolve(req ? req.result : undefined);
        t.onerror = () => reject(t.error);
        t.onabort = () => reject(t.error);
      }),
  );
}
const local = {
  async get(): Promise<Local> {
    const out: Record<string, unknown> = {};
    await db().then(
      (d) =>
        new Promise<void>((resolve, reject) => {
          const t = d.transaction("kv", "readonly");
          const st = t.objectStore("kv");
          const keys = st.getAllKeys();
          const vals = st.getAll();
          t.oncomplete = () => {
            keys.result.forEach((k, i) => (out[String(k)] = vals.result[i]));
            resolve();
          };
          t.onerror = () => reject(t.error);
        }),
    );
    const { settings } = (await chrome.storage.local.get("settings")) as { settings?: Partial<Settings> };
    return { ...(out as Local), settings: settings || {} };
  },
  async set(v: Partial<Local>) {
    const { settings, ...rest } = v;
    if (settings) await chrome.storage.local.set({ settings });
    const entries = Object.entries(rest);
    if (entries.length) await tx("readwrite", (st) => void entries.forEach(([k, x]) => (x === undefined ? st.delete(k) : st.put(x, k))));
  },
  async clear() {
    await tx("readwrite", (st) => st.clear());
    await chrome.storage.local.clear();
  },
};
const session = {
  get: async <T>(k: string): Promise<T | undefined> => ((await chrome.storage.session.get(k)) as Record<string, T>)[k],
  set: (v: Record<string, unknown>) => chrome.storage.session.set(v),
  remove: (k: string | string[]) => chrome.storage.session.remove(k),
};

async function settings(): Promise<Settings> {
  const l = await local.get();
  return { ...DEFAULTS, ...(l.settings || {}) };
}

// ---------- the open vault (memory only; rebuilt from session storage when Chrome restarts this worker) ----------

let vk: CryptoKey | null = null;
let items = new Map<string, Item>();
let opening: Promise<boolean> | null = null;

/** Is the vault open? Rebuilds the opened items after the worker was stopped (the key stays in session memory). */
async function ensureOpen(): Promise<boolean> {
  if (vk) return true;
  if (!opening)
    opening = (async () => {
      const raw = await session.get<string>("vk");
      if (!raw) return false;
      try {
        const key = await C.importVaultKey(C.unb64(raw));
        const l = await local.get();
        const next = new Map<string, Item>();
        for (const [id, x] of Object.entries(l.items || {})) {
          try {
            next.set(id, cleanItem(await C.openItem<Item>(key, id, x.data)));
          } catch {
            /* an item from another key: skipped */
          }
        }
        vk = key;
        items = next;
        return true;
      } catch {
        await session.remove("vk");
        return false;
      }
    })().finally(() => (opening = null));
  return opening;
}

async function touch() {
  await session.set({ lastActive: Date.now() });
}

async function lock() {
  vk = null;
  items = new Map();
  await session.remove(["vk", "tabs", "menus", "pendingLogin", "lastActive"]);
  await badge();
}

async function unlock(password: string): Promise<void> {
  const l = await local.get();
  if (!l.token || !l.kdf || !l.wrapped || !l.secretKey) throw new Error("Connect the extension on the Security page of your Passwords app first.");
  await sync().catch(() => {}); // a new master password set elsewhere arrives with the sync
  const fresh = await local.get();
  const unlockKey = await C.unlockKey(password, fresh.secretKey!, fresh.kdf!);
  const raw = await C.unwrapVaultKey(unlockKey, fresh.wrapped!);
  await session.set({ vk: C.b64(raw), lastActive: Date.now() });
  raw.fill(0);
  vk = null;
  await ensureOpen();
  await badge();
}

// ---------- the server ----------

async function api<T>(path: string, init?: RequestInit): Promise<T> {
  const l = await local.get();
  if (!l.server || !l.token) throw new Error("Not connected.");
  const res = await fetch(`${l.server}${path}`, { ...init, headers: { Authorization: `Bearer ${l.token}`, "Content-Type": "application/json", ...(init?.headers || {}) }, cache: "no-store", credentials: "omit" });
  const body = (await res.json().catch(() => ({}))) as T & { error?: string };
  if (res.status === 401) {
    await local.set({ syncError: body.error || "This browser was removed from the vault." });
    throw new Error(body.error || "This browser was removed from the vault.");
  }
  if (!res.ok) throw new Error(body.error || `The vault answered ${res.status}.`);
  return body;
}

interface Page {
  owner: string;
  device: { id: string; name: string };
  vault: { kdf: C.Kdf; wrapped_key: string; revision: number };
  items: { id: string; data: string; revision: number; deleted: boolean }[];
  more: boolean;
}

let syncing: Promise<void> | null = null;
/** Send what waits, then pull what changed since the last revision. */
function sync(): Promise<void> {
  if (!syncing) syncing = doSync().finally(() => (syncing = null));
  return syncing;
}
async function doSync() {
  const l = await local.get();
  if (!l.token) return;
  try {
    await flush();
    const since = l.revision || 0;
    const first = await api<Page>(`/api/passwords/device?since=${since}`);
    const rows = [...first.items];
    let more = first.more;
    while (more && rows.length) {
      const last = rows[rows.length - 1];
      const p = await api<Page>(`/api/passwords/device?since=${last.revision}&after=${last.id}`);
      rows.push(...p.items);
      more = p.more;
    }
    const cur = (await local.get()).items || {};
    const store = since === 0 ? {} : { ...cur };
    for (const r of rows) {
      if (r.deleted) delete store[r.id];
      else store[r.id] = { data: r.data, revision: r.revision };
    }
    if (!C.validKdf(first.vault.kdf)) throw new Error("The vault's key settings look wrong.");
    await local.set({ items: store, revision: Math.max(since, first.vault.revision), kdf: first.vault.kdf, wrapped: first.vault.wrapped_key, owner: first.owner, deviceName: first.device.name, lastSync: Date.now(), syncError: "" });
    if (vk) {
      for (const r of rows) {
        if (r.deleted) items.delete(r.id);
        else
          try {
            items.set(r.id, cleanItem(await C.openItem<Item>(vk, r.id, r.data)));
          } catch {
            items.delete(r.id);
          }
      }
      if (since === 0) for (const id of [...items.keys()]) if (!store[id]) items.delete(id);
    }
  } catch (e) {
    await local.set({ syncError: e instanceof Error ? e.message : "Sync failed." });
    throw e;
  }
}

/** Seal and queue one item (sent at once, kept for later when offline). */
async function putItem(id: string, item: Item) {
  if (!vk) throw new Error("Locked.");
  const data = await C.sealItem(vk, id, item);
  items.set(id, item);
  const l = await local.get();
  await local.set({ pending: { ...(l.pending || {}), [id]: { data, deleted: false } }, items: { ...(l.items || {}), [id]: { data, revision: l.revision || 0 } } });
}

/** Delete one item: gone here at once; the delete (a sealed "deleted" marker) is sent now, or with the next sync offline. */
async function deleteItem(id: string) {
  if (!vk) throw new Error("Locked.");
  const data = await C.sealItem(vk, id, { deleted: true });
  items.delete(id);
  const l = await local.get();
  const rest = { ...(l.items || {}) };
  delete rest[id];
  await local.set({ pending: { ...(l.pending || {}), [id]: { data, deleted: true } }, items: rest });
}

async function flush() {
  const l = await local.get();
  const list = Object.entries(l.pending || {}).map(([id, x]) => ({ id, ...x }));
  if (!list.length) return;
  for (let i = 0; i < list.length; i += 200) {
    await api(`/api/passwords/device`, { method: "POST", body: JSON.stringify({ action: "put", items: list.slice(i, i + 200) }) });
  }
  const now = (await local.get()).pending || {};
  for (const x of list) if (now[x.id]?.data === x.data) delete now[x.id];
  await local.set({ pending: now });
}

// ---------- which logins belong to a frame ----------

function candidates(site: Site, step?: Step | null): Candidate[] {
  const out: Candidate[] = [];
  for (const [id, it] of items) {
    if (step === "totp" && !it.totp) continue; // a code step: only logins that make codes
    const score = matchScore(it, site);
    if (score > 0) out.push({ id, username: it.username, score, lastUsed: it.lastUsed });
  }
  return out;
}

interface TabLogin {
  domain: string;
  itemId?: string;
  username: string;
  at: number;
}
async function tabLogin(tabId: number, domain: string): Promise<TabLogin | null> {
  const tabs = (await session.get<Record<string, TabLogin>>("tabs")) || {};
  const t = tabs[String(tabId)];
  return t && t.domain === domain ? t : null;
}
async function rememberTab(tabId: number, t: TabLogin) {
  const tabs = (await session.get<Record<string, TabLogin>>("tabs")) || {};
  tabs[String(tabId)] = t;
  await session.set({ tabs });
}

/** The top page of a tab, for "is this iframe from the same site as the page". */
async function topSite(tabId: number): Promise<Site | null> {
  try {
    const f = await chrome.webNavigation.getFrame({ tabId, frameId: 0 });
    return f?.url ? siteOf(f.url) : null;
  } catch {
    return null;
  }
}

const isWeb = (u?: string) => !!u && /^https?:\/\//.test(u);

interface ScanMsg {
  t: "scan";
  docId?: string;
  step: Step | null;
  hints: string[];
  typed: string;
  newPassword: boolean;
  totpField: boolean;
}

/** A content script found a login form. Answer: what the icon / menu should do, or the fill itself when certain. */
async function onScan(msg: ScanMsg, sender: chrome.runtime.MessageSender) {
  const l = await local.get();
  if (!l.token) return { paired: false };
  const site = sender.url && isWeb(sender.url) ? siteOf(sender.url) : null;
  if (!site || !sender.tab?.id || !msg.step) return { paired: true, ignore: true };
  await evaluatePending(sender, msg, "scan");
  if (!(await ensureOpen())) return { paired: true, locked: true };
  const cands = candidates(site, msg.step);
  const s = await settings();
  if (msg.newPassword) return { paired: true, locked: false, count: cands.length, generate: true };
  const prev = await tabLogin(sender.tab.id, site.domain);
  const d = decide(cands, { step: msg.step, hints: msg.hints.slice(0, 20), typed: msg.typed.slice(0, 500), session: prev, now: Date.now() });
  const top = sender.frameId === 0 ? site : await topSite(sender.tab.id);
  const sameTop = !!top && sameLogin(top, site);
  let fill: FillPayload | null = null;
  const sure = "fill" in d ? items.get(d.fill) : undefined;
  if ("fill" in d && sure && s.autofill && secureSite(site) && sameTop && !insecureFor(sure, site) && matchScore(sure, site) >= 3) {
    // the account is certain: fill on load (never on plain http, never into an iframe of another site)
    fill = await payload(d.fill, msg.step, sender.tab.id, site, d.why === "typed" ? "typed" : "auto");
  }
  // certain but not filled on load (another host of the site, an iframe, http): the list opens on focus with it on top
  return { paired: true, locked: false, count: cands.length, ask: "ask" in d || ("fill" in d && !fill), decision: "fill" in d ? "fill" : "ask" in d ? "ask" : "none", fill };
}

interface FillPayload {
  username?: string;
  password?: string;
  totp?: string;
  step: Step;
}

/** What goes into the page for one item and one step (only the fields that step needs). Remembers the pick for the next step. */
async function payload(id: string, step: Step, tabId: number, site: Site, how: "auto" | "pick" | "typed"): Promise<FillPayload | null> {
  const it = items.get(id);
  if (!it || matchScore(it, site) === 0) return null;
  await rememberTab(tabId, { domain: site.domain, itemId: id, username: it.username, at: Date.now() });
  const p: FillPayload = { step };
  if (step === "username" || step === "both") p.username = it.username;
  if (step === "password" || step === "both") p.password = it.password;
  if (step === "totp" && it.totp) p.totp = await totpNow(it.totp);
  if (how !== "typed" || step !== "username") markUsed(id).catch(() => {});
  return p;
}

async function totpNow(secret: string): Promise<string | undefined> {
  const k = parseKeyInput(secret);
  if ("error" in k) return undefined;
  return (await codesAt(base32Decode(k.key), k, Date.now())).code;
}

const usedQueue = new Set<string>();
async function markUsed(id: string) {
  const it = items.get(id);
  if (!it) return;
  const next = { ...it, lastUsed: Date.now(), uses: it.uses + 1 };
  items.set(id, next);
  usedQueue.add(id);
  await touch();
}
/** Last-used dates go to the server in one batch (alarm), not on every fill. */
async function flushUsed() {
  if (!usedQueue.size || !vk) return;
  const ids = [...usedQueue];
  usedQueue.clear();
  for (const id of ids) {
    const it = items.get(id);
    if (it) await putItem(id, it);
  }
  await sync().catch(() => {});
}

/** Picked by hand on another host of the same site (LastPass saved "www.site.com", the login is on "login.site.com"):
 *  the item learns this address, so the next visit fills on load. Never for sister sites or plain http. */
async function learnHost(id: string, site: Site) {
  const it = items.get(id);
  if (!it || site.scheme !== "https" || matchScore(it, site) !== 2 || it.urls.length >= 10) return;
  await putItem(id, { ...it, urls: [...it.urls, `https://${site.host}${site.port ? `:${site.port}` : ""}`] });
  sync().catch(() => {});
}

// ---------- the account menu (an extension iframe inside the page) ----------

interface MenuCtx {
  tabId: number;
  frameId: number;
  documentId?: string;
  url: string;
  step: Step;
  hints: string[];
  typed: string;
  newPassword: boolean;
  at: number;
}

async function openMenu(msg: Omit<ScanMsg, "t">, sender: chrome.runtime.MessageSender) {
  if (!sender.tab?.id || !sender.url || !isWeb(sender.url) || !msg.step) return { error: "no" };
  const nonce = C.b64(C.randomBytes(18)).replace(/[+/=]/g, "");
  const menus = (await session.get<Record<string, MenuCtx>>("menus")) || {};
  for (const [k, v] of Object.entries(menus)) if (Date.now() - v.at > 30 * 60_000 || v.tabId === sender.tab.id) delete menus[k];
  menus[nonce] = { tabId: sender.tab.id, frameId: sender.frameId ?? 0, documentId: sender.documentId, url: sender.url, step: msg.step, hints: msg.hints.slice(0, 20), typed: msg.typed.slice(0, 500), newPassword: msg.newPassword, at: Date.now() };
  await session.set({ menus });
  return { nonce };
}

async function menuCtx(nonce: unknown): Promise<MenuCtx | null> {
  if (typeof nonce !== "string") return null;
  const menus = (await session.get<Record<string, MenuCtx>>("menus")) || {};
  return menus[nonce] ?? null;
}

/** One of our own pages ("menu.html"). Pages framed into websites get a random per-session address
 *  (use_dynamic_url), so the path is compared, never the host. */
function isOwnPage(sender: chrome.runtime.MessageSender, page: string): boolean {
  if (sender.id !== chrome.runtime.id || !sender.url) return false;
  try {
    const u = new URL(sender.url);
    return u.protocol === "chrome-extension:" && u.pathname === `/${page}`;
  } catch {
    return false;
  }
}
/** Only the menu iframe itself (our page, inside the tab the menu was opened for) may use a menu. */
function fromOurFrame(sender: chrome.runtime.MessageSender, ctx: MenuCtx) {
  return isOwnPage(sender, "menu.html") && sender.tab?.id === ctx.tabId;
}

async function menuData(ctx: MenuCtx) {
  const site = siteOf(ctx.url)!;
  const l = await local.get();
  if (!(await ensureOpen())) return { locked: true, owner: l.owner, host: site.host };
  const cands = candidates(site, ctx.step);
  const prev = await tabLogin(ctx.tabId, site.domain);
  const d = decide(cands, { step: ctx.step, hints: ctx.hints, typed: ctx.typed, session: prev, now: Date.now() });
  const order = "ask" in d ? d.ask : "fill" in d ? [d.fill, ...cands.map((c) => c.id).filter((x) => x !== d.fill)] : [];
  const top = ctx.frameId === 0 ? site : await topSite(ctx.tabId);
  return {
    locked: false,
    host: site.host,
    step: ctx.step,
    why: "ask" in d ? d.why : "fill" in d ? "" : d.none,
    seen: "ask" in d ? d.seen : undefined,
    suggested: "fill" in d ? d.fill : undefined,
    insecure: site.scheme === "http" && !secureSite(site),
    otherSite: top && !sameLogin(top, site) ? top.host : undefined,
    generate: ctx.newPassword,
    entries: order.map((id) => {
      const it = items.get(id)!;
      return { id, title: titleOf(it), username: it.username, hasTotp: !!it.totp };
    }),
  };
}

/** Where a message for a menu goes: that exact document (a frame that navigated away meanwhile gets nothing). */
const target = (ctx: MenuCtx): chrome.tabs.MessageSendOptions => (ctx.documentId ? { documentId: ctx.documentId } : { frameId: ctx.frameId });

async function fillFrame(ctx: MenuCtx, p: FillPayload) {
  await chrome.tabs.sendMessage(ctx.tabId, { t: "fill", ...p }, target(ctx));
}

/** The page could hide our list or bar (opacity, a cover on top) to trick a click: the content script checks that
 *  our iframe is really showing, and it must have been on screen for a moment. */
async function overlayShowing(tabId: number, opts: chrome.tabs.MessageSendOptions, which: "menu" | "save"): Promise<boolean> {
  try {
    const r = (await chrome.tabs.sendMessage(tabId, { t: "overlay-check", which }, opts)) as { ok?: boolean } | undefined;
    return r?.ok === true;
  } catch {
    return false;
  }
}

// ---------- saving new logins and changed passwords ----------

interface PendingLogin {
  tabId: number;
  url: string;
  domain: string;
  host: string;
  username: string;
  password: string;
  at: number;
  docId: string;
  generated?: boolean;
}

async function onSubmit(msg: { username: string; password: string; docId: string; generated?: boolean }, sender: chrome.runtime.MessageSender) {
  if (!sender.tab?.id || !sender.url || !isWeb(sender.url) || !msg.password) return;
  const site = siteOf(sender.url)!;
  const prev = await tabLogin(sender.tab.id, site.domain);
  // the page's own name for the account first; the step before only when it is recent (never an old tab's pick)
  const recent = prev && Date.now() - prev.at <= SESSION_MS ? prev.username : "";
  const username = (msg.username || recent || "").slice(0, 500);
  const pending = (await session.get<Record<string, PendingLogin>>("pendingLogin")) || {};
  pending[String(sender.tab.id)] = { tabId: sender.tab.id, url: sender.url, domain: site.domain, host: site.host, username, password: msg.password.slice(0, 1000), at: Date.now(), docId: msg.docId, generated: msg.generated };
  await session.set({ pendingLogin: pending });
}

/** A username typed by hand on an email-first page: remembered for the password step. */
async function onUsernameStep(msg: { username: string }, sender: chrome.runtime.MessageSender) {
  if (!sender.tab?.id || !sender.url || !isWeb(sender.url) || !msg.username) return;
  const site = siteOf(sender.url)!;
  const prev = await tabLogin(sender.tab.id, site.domain);
  if (prev && sameUser(prev.username, msg.username) && Date.now() - prev.at < 15 * 60_000) return rememberTab(sender.tab.id, { ...prev, at: Date.now() });
  await rememberTab(sender.tab.id, { domain: site.domain, username: msg.username.slice(0, 500), at: Date.now() });
}

/** After a submit, the next page (or the same page, a moment later) tells whether it worked: then offer to save. */
async function evaluatePending(sender: chrome.runtime.MessageSender, scan: { step: Step | null; docId?: string; stillThere?: boolean }, kind: "scan" | "after") {
  if (!sender.tab?.id || sender.frameId !== 0) return;
  const pending = (await session.get<Record<string, PendingLogin>>("pendingLogin")) || {};
  const p = pending[String(sender.tab.id)];
  if (!p) return;
  const age = Date.now() - p.at;
  const sameDoc = scan.docId === p.docId;
  if (age > 60_000) {
    delete pending[String(sender.tab.id)];
    return session.set({ pendingLogin: pending });
  }
  // the same document: only its own check a moment after the submit counts (still the password form = not done or failed)
  if (sameDoc && (kind === "scan" || scan.stillThere)) return;
  const site = sender.url ? siteOf(sender.url) : null;
  // a new page with a password box on the same host right away = the password was probably wrong
  if (!sameDoc && site && site.host === p.host && scan.step && (scan.step === "password" || scan.step === "both")) {
    delete pending[String(sender.tab.id)];
    return session.set({ pendingLogin: pending });
  }
  delete pending[String(sender.tab.id)];
  await session.set({ pendingLogin: pending });
  await offerSave(p);
}

async function offerSave(p: PendingLogin) {
  const s = await settings();
  if (s.neverSave.includes(p.domain)) return;
  if (!(await ensureOpen())) return; // locked: nothing can be compared or sealed
  const site = siteOf(p.url)!;
  // only the same host may replace a saved password (a page on another subdomain could otherwise overwrite it)
  const sameSite = [...items.entries()].filter(([, it]) => matchScore(it, site) >= 2 && (p.username ? sameUser(it.username, p.username) : !it.username));
  if (sameSite.some(([, it]) => it.password === p.password)) return; // already saved as it is
  const same = sameSite.filter(([, it]) => matchScore(it, site) >= 3);
  const kind = same.length ? "update" : "new";
  const nonce = C.b64(C.randomBytes(18)).replace(/[+/=]/g, "");
  const saves = (await session.get<Record<string, PendingLogin & { kind: string; itemId?: string }>>("saves")) || {};
  for (const [k, v] of Object.entries(saves)) if (Date.now() - v.at > 10 * 60_000) delete saves[k];
  saves[nonce] = { ...p, kind, itemId: same[0]?.[0], at: Date.now() };
  await session.set({ saves });
  await chrome.tabs.sendMessage(p.tabId, { t: "save-prompt", nonce }, { frameId: 0 }).catch(() => {});
}

// ---------- the popup + the keyboard shortcut ----------

async function activeTab(): Promise<chrome.tabs.Tab | undefined> {
  const [tab] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
  return tab;
}

/** Fill one item into every frame of the active tab that belongs to it (the popup's Fill). */
async function fillTab(id: string) {
  const tab = await activeTab();
  if (!tab?.id) throw new Error("No tab.");
  const it = items.get(id);
  if (!it) throw new Error("Not found.");
  const frames = (await chrome.webNavigation.getAllFrames({ tabId: tab.id })) || [];
  let sent = 0;
  for (const f of frames) {
    const site = isWeb(f.url) ? siteOf(f.url) : null;
    if (!site || matchScore(it, site) === 0) continue;
    await rememberTab(tab.id, { domain: site.domain, itemId: id, username: it.username, at: Date.now() });
    const totp = it.totp ? await totpNow(it.totp) : undefined;
    const doc = (f as { documentId?: string }).documentId;
    const r = (await chrome.tabs.sendMessage(tab.id, { t: "fill", step: "any", username: it.username, password: it.password, totp }, doc ? { documentId: doc } : { frameId: f.frameId }).catch(() => null)) as { ok?: boolean } | null;
    if (r?.ok) sent++;
  }
  if (!sent) throw new Error(`No login form for this account on ${tab.url ? hostOf(tab.url) : "this page"}.`);
  await markUsed(id);
}

async function popupState() {
  const l = await local.get();
  const open = await ensureOpen();
  const tab = await activeTab();
  const site = tab?.url && isWeb(tab.url) ? siteOf(tab.url) : null;
  const list = open && site ? candidates(site).sort((a, b) => b.score - a.score || b.lastUsed - a.lastUsed) : [];
  return {
    version: VERSION,
    paired: !!l.token,
    locked: !open,
    owner: l.owner,
    deviceName: l.deviceName,
    server: l.server,
    host: site?.host,
    count: open ? items.size : Object.keys(l.items || {}).length,
    matches: list.map((c) => brief(c.id)),
    lastSync: l.lastSync,
    syncError: l.syncError,
    pending: Object.keys(l.pending || {}).length,
    settings: await settings(),
    chromeSaving: await chromeSavingState(),
  };
}

function brief(id: string) {
  const it = items.get(id)!;
  return { id, title: titleOf(it), username: it.username, host: hostOf(it.urls[0] || ""), type: it.type, hasTotp: !!it.totp };
}

async function chromeSavingState(): Promise<"on" | "off" | "unknown"> {
  try {
    const r = await chrome.privacy.services.passwordSavingEnabled.get({});
    return r.value ? "on" : "off";
  } catch {
    return "unknown";
  }
}

// ---------- pairing from the web app ----------

async function pair(msg: { token: string; deviceId: string; owner: string; server: string; secretKey: string; name?: string }) {
  const sk = C.parseSecretKey(msg.secretKey);
  if ("error" in sk) throw new Error(sk.error);
  if (!/^pwd_[A-Za-z0-9_-]{43}$/.test(msg.token)) throw new Error("Not a valid connect token.");
  const server = new URL(msg.server).origin;
  const s = await settings();
  if (server !== PROD && !(s.dev && /^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/.test(server))) throw new Error("This vault address is not your Passwords app.");
  const before = await local.get();
  await lock();
  await local.set({ server, token: msg.token, deviceId: msg.deviceId, owner: msg.owner, secretKey: sk.key, revision: 0, items: {}, pending: before.owner === msg.owner ? before.pending || {} : {}, syncError: "" });
  await sync();
  // two password managers fight over the same forms: Chrome's own one is turned off (popup > Settings turns it back on)
  await chrome.privacy.services.passwordSavingEnabled.set({ value: false }).catch(() => {});
  await badge();
}

async function unpair() {
  await chrome.privacy.services.passwordSavingEnabled.clear({}).catch(() => {});
  await lock();
  await local.clear();
  await badge();
}

// ---------- the toolbar badge ----------

async function badge() {
  const l = await local.get();
  const open = !!vk || !!(await session.get<string>("vk"));
  await chrome.action.setBadgeBackgroundColor({ color: "#0078D4" });
  await chrome.action.setBadgeText({ text: !l.token ? "!" : open ? "" : "" });
  await chrome.action.setTitle({ title: !l.token ? "Passwords: not connected" : open ? "Passwords" : "Passwords (locked)" });
}

// ---------- messages ----------

type Msg = { t: string; [k: string]: unknown };
const str = (v: unknown, max: number) => (typeof v === "string" ? v.slice(0, max) : "");
const STEPS: Step[] = ["password", "username", "both", "totp"];
const stepOf = (v: unknown): Step | null => (STEPS.includes(v as Step) ? (v as Step) : null);
/** A content script's scan, every field checked (its strings come from the web page). */
const scanOf = (m: Msg): ScanMsg => ({
  t: "scan",
  step: stepOf(m.step),
  hints: Array.isArray(m.hints) ? m.hints.slice(0, 20).map((x) => str(x, 200)).filter(Boolean) : [],
  typed: str(m.typed, 500),
  newPassword: m.newPassword === true,
  totpField: m.totpField === true,
  docId: str(m.docId, 64),
});

const fromExtensionPage = (sender: chrome.runtime.MessageSender, page: string) => isOwnPage(sender, page);

async function handle(msg: Msg, sender: chrome.runtime.MessageSender): Promise<unknown> {
  if (sender.id !== chrome.runtime.id) return { error: "no" };
  // a content script: in a tab, on a web address (our own framed pages are chrome-extension:)
  const fromContent = !!sender.tab && isWeb(sender.url);
  switch (msg.t) {
    // --- from content scripts in web pages ---
    case "scan":
      if (!fromContent) return { error: "no" };
      return onScan(scanOf(msg), sender);
    case "after":
      if (!fromContent) return { error: "no" };
      await evaluatePending(sender, { step: stepOf(msg.step), docId: str(msg.docId, 64), stillThere: msg.stillThere === true }, "after");
      return {};
    case "menu":
      if (!fromContent) return { error: "no" };
      return openMenu(scanOf(msg), sender);
    case "submit":
      if (!fromContent) return { error: "no" };
      await onSubmit({ username: str(msg.username, 500), password: str(msg.password, 1000), docId: str(msg.docId, 64), generated: msg.generated === true }, sender);
      return {};
    case "username-step":
      if (!fromContent) return { error: "no" };
      await onUsernameStep({ username: str(msg.username, 500) }, sender);
      return {};
    case "relay": {
      // the content script asks to pass a size / key / filter to its menu iframe (extension pages get runtime messages)
      if (!fromContent) return { error: "no" };
      chrome.runtime.sendMessage({ t: "menu-event", nonce: msg.nonce, event: msg.event }).catch(() => {});
      return {};
    }

    // --- from the menu iframe ---
    case "menu-data": {
      const ctx = await menuCtx(msg.nonce);
      if (!ctx || !fromOurFrame(sender, ctx)) return { error: "This menu expired. Click the field again." };
      return menuData(ctx);
    }
    case "menu-pick": {
      const ctx = await menuCtx(msg.nonce);
      if (!ctx || !fromOurFrame(sender, ctx) || typeof msg.id !== "string") return { error: "This menu expired." };
      if (!(await ensureOpen())) return { error: "Locked." };
      const site = siteOf(ctx.url)!;
      // plain http, or a form inside another site's page: only after the person confirms the warning in the list
      const top = ctx.frameId === 0 ? site : await topSite(ctx.tabId);
      const risky = !secureSite(site) || !top || !sameLogin(top, site);
      if (risky && msg.confirm !== true) return { confirm: true };
      if (!(await overlayShowing(ctx.tabId, target(ctx), "menu"))) return { error: "The list was hidden by the page. Nothing was filled." };
      const step = (msg.field === "totp" ? "totp" : ctx.step) as Step;
      const p = await payload(msg.id, step === "totp" ? "totp" : step, ctx.tabId, site, "pick");
      if (!p) return { error: "This login is not for this site." };
      await fillFrame(ctx, p);
      await learnHost(msg.id, site);
      await touch();
      return { ok: true };
    }
    case "menu-generate": {
      const ctx = await menuCtx(msg.nonce);
      if (!ctx || !fromOurFrame(sender, ctx)) return { error: "This menu expired." };
      const pw = generatePassword({ length: 20 });
      await chrome.tabs.sendMessage(ctx.tabId, { t: "fill", step: "new", password: pw, generated: true }, target(ctx));
      return { ok: true };
    }
    case "menu-unlock": {
      const ctx = await menuCtx(msg.nonce);
      if (!ctx || !fromOurFrame(sender, ctx) || typeof msg.password !== "string") return { error: "This menu expired." };
      try {
        await unlock(msg.password);
        return menuData(ctx);
      } catch (e) {
        return { error: e instanceof C.WrongPassword ? "Wrong master password." : e instanceof Error ? e.message : "Could not unlock." };
      }
    }
    case "menu-close": {
      const ctx = await menuCtx(msg.nonce);
      if (!ctx || !fromOurFrame(sender, ctx)) return {};
      await chrome.tabs.sendMessage(ctx.tabId, { t: "menu-close", focus: msg.focus === true }, target(ctx)).catch(() => {});
      return {};
    }
    case "menu-size": {
      const ctx = await menuCtx(msg.nonce);
      if (!ctx || !fromOurFrame(sender, ctx)) return {};
      await chrome.tabs.sendMessage(ctx.tabId, { t: "menu-size", h: Number(msg.h) || 0 }, target(ctx)).catch(() => {});
      return {};
    }

    // --- from the save bar iframe ---
    case "save-data":
    case "save-do": {
      if (!fromExtensionPage(sender, "save.html")) return { error: "no" };
      const saves = (await session.get<Record<string, PendingLogin & { kind: string; itemId?: string }>>("saves")) || {};
      const p = typeof msg.nonce === "string" ? saves[msg.nonce] : undefined;
      const close = () => (sender.tab?.id ? chrome.tabs.sendMessage(sender.tab.id, { t: "save-close" }, { frameId: 0 }).catch(() => {}) : undefined);
      if (!p || sender.tab?.id !== p.tabId) {
        if (msg.t === "save-do") await close(); // an old bar never gets stuck
        return { error: "This prompt expired." };
      }
      if (msg.t === "save-data") return { kind: p.kind, host: p.host, username: p.username, generated: !!p.generated };
      if (msg.action === "save" && !(await overlayShowing(p.tabId, { frameId: 0 }, "save"))) return { error: "The page covered this bar. Nothing was saved." };
      if (msg.action === "save" && !(await ensureOpen())) return { error: "The vault is locked: unlock it in the toolbar button, then press Save again." };
      const forget = async () => {
        delete saves[msg.nonce as string];
        await session.set({ saves });
      };
      if (msg.action === "never") {
        const s = await settings();
        const l = await local.get();
        await local.set({ settings: { ...(l.settings || {}), neverSave: [...new Set([...s.neverSave, p.domain])] } });
        await forget();
        return close();
      }
      if (msg.action !== "save") {
        await forget();
        return close();
      }
      const username = typeof msg.username === "string" ? msg.username.slice(0, 500) : p.username;
      const now = Date.now();
      if (p.kind === "update" && p.itemId && items.get(p.itemId)) {
        await putItem(p.itemId, withEdit(items.get(p.itemId)!, { password: p.password, username }, now));
      } else {
        const origin = new URL(p.url).origin;
        await putItem(C.newId(), cleanItem({ type: "login", name: p.host.replace(/^www\./, ""), urls: [origin], username, password: p.password, source: "extension", created: now, updated: now, lastUsed: now, uses: 1 }, now));
      }
      await forget(); // saved on this device (sent now, or with the next sync when offline)
      await sync().catch(() => {});
      await close();
      return { ok: true };
    }

    // --- from the popup ---
    case "state":
      if (!fromExtensionPage(sender, "popup.html")) return { error: "no" };
      return popupState();
    case "unlock":
      if (!fromExtensionPage(sender, "popup.html") || typeof msg.password !== "string") return { error: "no" };
      try {
        await unlock(msg.password);
        return popupState();
      } catch (e) {
        return { error: e instanceof C.WrongPassword ? "Wrong master password." : e instanceof Error ? e.message : "Could not unlock." };
      }
    case "lock":
      if (!fromExtensionPage(sender, "popup.html")) return { error: "no" };
      await lock();
      return popupState();
    case "search": {
      if (!fromExtensionPage(sender, "popup.html") || !(await ensureOpen())) return { error: "no" };
      const q = String(msg.q || "");
      const out = [...items.entries()].filter(([, it]) => matchesQuery(it, q)).sort((a, b) => b[1].lastUsed - a[1].lastUsed || titleOf(a[1]).localeCompare(titleOf(b[1]))).slice(0, 50);
      return { results: out.map(([id]) => brief(id)) };
    }
    case "reveal": {
      // the popup's Copy buttons
      if (!fromExtensionPage(sender, "popup.html") || !(await ensureOpen()) || typeof msg.id !== "string") return { error: "no" };
      const it = items.get(msg.id);
      if (!it) return { error: "Not found." };
      await touch();
      if (msg.field === "username") return { value: it.username };
      if (msg.field === "password") return { value: it.password };
      if (msg.field === "totp") return { value: it.totp ? await totpNow(it.totp) : "" };
      if (msg.field === "notes") return { value: it.notes };
      return { error: "no" };
    }
    case "delete": {
      // the popup's Delete, after its "Are you sure?"
      if (!fromExtensionPage(sender, "popup.html") || !(await ensureOpen()) || typeof msg.id !== "string" || !items.has(msg.id)) return { error: "Not found." };
      await deleteItem(msg.id);
      await sync().catch(() => {});
      const l = await local.get();
      return { ok: true, waiting: !!l.pending?.[msg.id] };
    }
    case "fill-tab":
      if (!fromExtensionPage(sender, "popup.html") || !(await ensureOpen()) || typeof msg.id !== "string") return { error: "no" };
      try {
        await fillTab(msg.id);
        return { ok: true };
      } catch (e) {
        return { error: e instanceof Error ? e.message : "Could not fill." };
      }
    case "generate":
      if (!fromExtensionPage(sender, "popup.html")) return { error: "no" };
      return { value: generatePassword({ length: Number(msg.length) || 20, digits: msg.digits !== false, symbols: msg.symbols !== false }) };
    case "sync":
      if (!fromExtensionPage(sender, "popup.html")) return { error: "no" };
      await sync().catch(() => {});
      return popupState();
    case "settings": {
      if (!fromExtensionPage(sender, "popup.html")) return { error: "no" };
      const l = await local.get();
      const patch = (msg.patch || {}) as Partial<Settings> & { chromeSaving?: boolean };
      const next: Partial<Settings> = { ...(l.settings || {}) };
      if (typeof patch.autofill === "boolean") next.autofill = patch.autofill;
      if (typeof patch.lockOnSleep === "boolean") next.lockOnSleep = patch.lockOnSleep;
      if (typeof patch.lockMinutes === "number" && patch.lockMinutes >= 0 && patch.lockMinutes <= 7 * 1440) next.lockMinutes = patch.lockMinutes;
      if (Array.isArray(patch.neverSave)) next.neverSave = patch.neverSave.filter((x) => typeof x === "string").slice(0, 500);
      await local.set({ settings: next });
      if (typeof patch.chromeSaving === "boolean") await chrome.privacy.services.passwordSavingEnabled.set({ value: patch.chromeSaving }).catch(() => {});
      return popupState();
    }
    case "pair-code": {
      if (!fromExtensionPage(sender, "popup.html") || typeof msg.code !== "string") return { error: "no" };
      try {
        const c = JSON.parse(atob(msg.code.trim())) as { t: string; d: string; o: string; s: string; k: string };
        await pair({ token: c.t, deviceId: c.d, owner: c.o, server: c.s, secretKey: c.k });
        return popupState();
      } catch (e) {
        return { error: e instanceof Error && !/JSON|atob|decode/i.test(e.message) ? e.message : "This is not a connect code from your Passwords app." };
      }
    }
    case "unpair":
      if (!fromExtensionPage(sender, "popup.html")) return { error: "no" };
      await unpair();
      return popupState();
  }
  return { error: "unknown" };
}

chrome.runtime.onMessage.addListener((msg: Msg, sender, reply) => {
  if (!msg || typeof msg.t !== "string" || msg.t === "menu-event") return false;
  handle(msg, sender).then(reply, (e) => reply({ error: e instanceof Error ? e.message : "Failed." }));
  return true;
});

// the web app's Security page: "is the extension here?" and "connect this browser"
chrome.runtime.onMessageExternal.addListener((msg: { type?: string } & Record<string, unknown>, sender, reply) => {
  (async () => {
    const origin = sender.origin || (sender.url ? new URL(sender.url).origin : "");
    const s = await settings();
    const trusted = origin === PROD || (s.dev && /^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/.test(origin));
    if (msg?.type === "hello") {
      const l = await local.get();
      return trusted ? { version: VERSION, paired: !!l.token, owner: l.owner, deviceId: l.deviceId } : { version: VERSION };
    }
    if (!trusted) return { error: "This page can't connect the extension." };
    if (msg?.type === "pair") {
      if (String(msg.server) !== origin) return { error: "The vault address must be this site." };
      await pair(msg as unknown as Parameters<typeof pair>[0]);
      return { ok: true };
    }
    return { error: "unknown" };
  })().then(reply, (e) => reply({ error: e instanceof Error ? e.message : "Failed." }));
  return true;
});

chrome.commands.onCommand.addListener(async (cmd) => {
  if (cmd !== "fill") return;
  const tab = await activeTab();
  if (tab?.id) chrome.tabs.sendMessage(tab.id, { t: "shortcut" }).catch(() => {});
});

// ---------- updating itself ----------
// Unpacked extensions don't update from a store. `npm run extension:build` can write each new build straight into the
// folder your browser loaded the extension from (EXTENSION_LOCAL_DIR). Here we look at that folder every minute; once a
// newer build has fully arrived (every file's sha256 matches its files.json, so a half-copied folder never loads) we
// reload from disk. Needs Developer mode on (it is: Load unpacked needs it).

const newer = (a: string, b: string) => {
  const x = a.split(".").map(Number);
  const y = b.split(".").map(Number);
  for (let i = 0; i < 3; i++) if ((x[i] || 0) !== (y[i] || 0)) return (x[i] || 0) > (y[i] || 0);
  return false;
};

async function sha256Of(path: string): Promise<string> {
  const buf = await (await fetch(chrome.runtime.getURL(path), { cache: "no-store" })).arrayBuffer();
  return [...new Uint8Array(await crypto.subtle.digest("SHA-256", buf))].map((b) => b.toString(16).padStart(2, "0")).join("");
}

let checkingDisk = false;
async function checkDiskUpdate() {
  if (checkingDisk) return;
  checkingDisk = true;
  try {
    const res = await fetch(chrome.runtime.getURL("files.json"), { cache: "no-store" });
    if (!res.ok) return;
    const build = (await res.json()) as { version?: string; files?: Record<string, string> };
    if (!build.version || !build.files || !newer(build.version, VERSION)) return;
    for (const [path, hash] of Object.entries(build.files)) if ((await sha256Of(path)) !== hash) return; // still arriving
    await flushUsed().catch(() => {});
    chrome.runtime.reload();
  } catch {
    /* no files.json yet (an old folder) or mid-copy: next minute */
  } finally {
    checkingDisk = false;
  }
}

// ---------- timers ----------

chrome.alarms.create("tick", { periodInMinutes: 1 });
chrome.alarms.create("sync", { periodInMinutes: 5 });
chrome.alarms.onAlarm.addListener(async (a) => {
  if (a.name === "tick") {
    const s = await settings();
    const last = (await session.get<number>("lastActive")) || 0;
    if (s.lockMinutes > 0 && last && Date.now() - last > s.lockMinutes * 60_000) await lock();
    await flushUsed().catch(() => {});
    await checkDiskUpdate();
  }
  if (a.name === "sync") await sync().catch(() => {});
});
chrome.idle.onStateChanged.addListener(async (state) => {
  if (state === "locked" && (await settings()).lockOnSleep) await lock();
});
chrome.runtime.onInstalled.addListener(() => {
  badge().catch(() => {});
});
chrome.runtime.onStartup.addListener(() => {
  badge().catch(() => {});
  sync().catch(() => {});
});
chrome.tabs.onRemoved.addListener(async (tabId) => {
  const tabs = (await session.get<Record<string, TabLogin>>("tabs")) || {};
  if (tabs[String(tabId)]) {
    delete tabs[String(tabId)];
    await session.set({ tabs });
  }
});

setTimeout(() => checkDiskUpdate(), 5000);
