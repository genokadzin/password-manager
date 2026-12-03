"use client";
// The web app's vault in memory. Unlocked = the vault key (a non-extractable CryptoKey) and the opened items live only in
// this module's variables; nothing plain is ever written to localStorage, the server or a log. Lock (by hand, after 15
// idle minutes, on sign-out) drops all of it. The Secret Key of this device is the one thing kept in localStorage (like
// 1Password keeps it on each device).
import { useSyncExternalStore } from "react";
import { api, onSession } from "@/lib/auth/client";
import * as C from "@/lib/passwords/crypto";
import { cleanItem, sameKey, withEdit, type Item } from "@/lib/passwords/items";
import { PAGE_LOCK_MS, secretKeyStorage } from "@/lib/passwords/shared";

export interface Entry {
  id: string;
  item: Item;
  revision: number;
}
interface VaultMeta {
  kdf: C.Kdf;
  wrapped_key: string;
  revision: number;
  created_at?: string;
}
export type Phase = "loading" | "error" | "none" | "locked" | "unlocked";

interface State {
  phase: Phase;
  error: string;
  email: string;
  meta: VaultMeta | null;
  entries: Entry[];
  /** Items that could not be opened (should never happen; shown so nothing is silently missing). */
  broken: string[];
  syncing: boolean;
  syncError: string;
  version: number;
}

let state: State = { phase: "loading", error: "", email: "", meta: null, entries: [], broken: [], syncing: false, syncError: "", version: 0 };
let vk: CryptoKey | null = null;
let cursor = 0;
const map = new Map<string, Entry>();
const listeners = new Set<() => void>();

function set(patch: Partial<State>) {
  state = { ...state, ...patch, version: state.version + 1 };
  listeners.forEach((l) => l());
}
const publish = () => set({ entries: [...map.values()] });

export function useVault(): State {
  return useSyncExternalStore(
    (l) => {
      listeners.add(l);
      return () => listeners.delete(l);
    },
    () => state,
    () => state,
  );
}
export const vaultState = () => state;

// ---------- the Secret Key on this device ----------

export function localSecretKey(email: string): string | null {
  try {
    const v = localStorage.getItem(secretKeyStorage(email));
    const p = v ? C.parseSecretKey(v) : null;
    return p && "key" in p ? p.key : null;
  } catch {
    return null;
  }
}
function keepSecretKey(email: string, key: string) {
  try {
    localStorage.setItem(secretKeyStorage(email), key);
  } catch {
    /* private mode: it is asked for on every unlock */
  }
}
export function forgetSecretKey(email: string) {
  try {
    localStorage.removeItem(secretKeyStorage(email));
  } catch {
    /* nothing kept */
  }
}

// ---------- server ----------

async function call<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await api(path, init);
  const body = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(body.error || `The vault answered ${res.status}.`);
  return body as T;
}
const post = <T>(body: unknown) => call<T>("/api/passwords", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });

interface Page {
  vault: VaultMeta | null;
  items: { id: string; data: string; revision: number; deleted: boolean }[];
  more: boolean;
}

/** All changes after `since`, every page. */
async function pull(since: number): Promise<{ meta: VaultMeta | null; rows: Page["items"] }> {
  const first = await call<Page>(`/api/passwords?since=${since}`);
  const rows = [...first.items];
  let more = first.more;
  while (more && rows.length) {
    const last = rows[rows.length - 1];
    const page = await call<Page>(`/api/passwords?since=${last.revision}&after=${last.id}`);
    rows.push(...page.items);
    more = page.more;
  }
  return { meta: first.vault, rows };
}

/** First load: is there a vault for this login? (No items are opened before unlocking.) */
export async function load(email: string) {
  if (state.phase === "unlocked" && state.email === email) return;
  set({ phase: "loading", error: "", email });
  try {
    const page = await call<Page>("/api/passwords?head=1");
    if (!page.vault) return set({ phase: "none", meta: null });
    set({ phase: "locked", meta: page.vault });
  } catch (e) {
    set({ phase: "error", error: e instanceof Error ? e.message : "The vault could not be loaded." });
  }
}

async function openRows(rows: Page["items"], key: CryptoKey) {
  const broken: string[] = [];
  for (const r of rows) {
    if (vk !== key) return broken; // locked meanwhile: nothing goes back into memory
    if (r.deleted) {
      map.delete(r.id);
      continue;
    }
    try {
      const item = cleanItem(await C.openItem<Item>(key, r.id, r.data));
      if (vk !== key) return broken;
      map.set(r.id, { id: r.id, item, revision: r.revision });
    } catch {
      broken.push(r.id);
    }
  }
  return broken;
}

/** Unlock with the master password (+ the Secret Key when this device has none yet). Throws C.WrongPassword.
 *  The password is checked against the sealed vault key first; only then is the whole vault downloaded. */
export async function unlock(password: string, secretKey?: string) {
  const email = state.email;
  const sk = secretKey ? C.parseSecretKey(secretKey) : null;
  if (sk && "error" in sk) throw new Error(sk.error);
  const key = sk && "key" in sk ? sk.key : localSecretKey(email);
  if (!key) throw new Error("Type the Secret Key from your Emergency Kit.");
  const open = async (meta: VaultMeta) => C.unwrapVaultKey(await C.unlockKey(password, key, meta.kdf), meta.wrapped_key);
  let meta = state.meta;
  if (!meta) throw new Error("There is no vault yet.");
  let raw: C.Bytes;
  try {
    raw = await open(meta);
  } catch (e) {
    if (!(e instanceof C.WrongPassword)) throw e;
    // the master password may have been changed on another device since this page loaded
    const fresh = (await call<Page>("/api/passwords?head=1")).vault;
    if (!fresh || fresh.wrapped_key === meta.wrapped_key) throw e;
    meta = fresh;
    raw = await open(meta);
  }
  const vaultKey = await C.importVaultKey(raw);
  raw.fill(0);
  const { meta: now, rows } = await pull(0);
  vk = vaultKey;
  keepSecretKey(email, key);
  map.clear();
  cursor = (now ?? meta).revision;
  const broken = await openRows(rows, vaultKey);
  set({ phase: "unlocked", meta: now ?? meta, broken, syncError: "", syncing: false });
  publish();
  armIdleLock();
}

export function lock() {
  vk = null;
  map.clear();
  cursor = 0;
  if (state.phase === "unlocked") set({ phase: state.meta ? "locked" : "none", entries: [], broken: [], syncing: false });
  else if (state.syncing) set({ syncing: false });
}

/** Pull what other devices (the extension) changed. */
export async function sync() {
  const key = vk;
  if (!key || state.syncing) return;
  set({ syncing: true });
  try {
    const { meta, rows } = await pull(cursor);
    if (vk !== key) return;
    // a new master password set on another device: this page keeps working, the next unlock needs the new one
    if (meta && meta.wrapped_key !== state.meta?.wrapped_key) set({ meta });
    const broken = await openRows(rows, key);
    if (vk !== key) return;
    if (meta) cursor = Math.max(cursor, meta.revision);
    set({ syncError: "", broken: [...new Set([...state.broken, ...broken])] });
    publish();
  } catch (e) {
    if (vk === key) set({ syncError: e instanceof Error ? e.message : "Sync failed." });
  } finally {
    if (state.syncing) set({ syncing: false });
  }
}

// ---------- create ----------

/** Make the vault. The Secret Key is kept on this device first, so a reload can't lose it. */
export async function create(password: string, secretKey: string): Promise<void> {
  const email = state.email;
  const kdf = C.newKdf();
  const raw = C.newVaultKeyBytes();
  const unlockK = await C.unlockKey(password, secretKey, kdf);
  const wrapped = await C.wrapVaultKey(unlockK, raw);
  const before = localSecretKey(email);
  keepSecretKey(email, secretKey); // first, so a reload during the request can't lose it
  let vault: VaultMeta;
  try {
    vault = (await post<{ vault: VaultMeta }>({ action: "create", kdf, wrapped_key: wrapped })).vault;
  } catch (e) {
    if (before) keepSecretKey(email, before);
    else forgetSecretKey(email);
    throw e;
  }
  vk = await C.importVaultKey(raw);
  raw.fill(0);
  map.clear();
  cursor = vault.revision;
  set({ phase: "unlocked", meta: vault, broken: [] });
  publish();
  armIdleLock();
}

/** A new master password: re-seal the vault key (checked against the old password first). */
export async function changePassword(oldPassword: string, newPassword: string): Promise<void> {
  const meta = state.meta;
  const key = localSecretKey(state.email);
  if (!meta || !key || !vk) throw new Error("Unlock the vault first.");
  const raw = await C.unwrapVaultKey(await C.unlockKey(oldPassword, key, meta.kdf), meta.wrapped_key);
  const kdf = C.newKdf();
  const wrapped = await C.wrapVaultKey(await C.unlockKey(newPassword, key, kdf), raw);
  raw.fill(0);
  await post({ action: "rekey", kdf, wrapped_key: wrapped, was: meta.wrapped_key });
  set({ meta: { ...meta, kdf, wrapped_key: wrapped } });
}

/** The master password is right (for the Emergency Kit and the export, which show secrets). */
export async function checkPassword(password: string): Promise<boolean> {
  const meta = state.meta;
  const key = localSecretKey(state.email);
  if (!meta || !key) return false;
  try {
    (await C.unwrapVaultKey(await C.unlockKey(password, key, meta.kdf), meta.wrapped_key)).fill(0);
    return true;
  } catch {
    return false;
  }
}

// ---------- write ----------

const MAX_BATCH_BYTES = 2_500_000;

async function putSealed(list: { id: string; data: string; deleted: boolean }[], onProgress?: (done: number) => void) {
  try {
    await putBatches(list, onProgress);
  } catch (e) {
    // some batches may be saved: pull them (from before this write) so the page shows them and a retry skips them
    cursor = Math.min(cursor, startCursor);
    await sync().catch(() => {});
    throw e;
  }
}
let startCursor = 0;
async function putBatches(list: { id: string; data: string; deleted: boolean }[], onProgress?: (done: number) => void) {
  startCursor = cursor;
  let done = 0;
  let batch: typeof list = [];
  let bytes = 0;
  const flush = async () => {
    if (!batch.length) return;
    const { revision } = await post<{ revision: number }>({ action: "put", items: batch });
    if (revision === cursor + 1) cursor = revision; // nobody else wrote in between: no need to pull our own write
    done += batch.length;
    onProgress?.(done);
    batch = [];
    bytes = 0;
  };
  for (const x of list) {
    if (batch.length >= 400 || bytes + x.data.length > MAX_BATCH_BYTES) await flush();
    batch.push(x);
    bytes += x.data.length + 64;
  }
  await flush();
}

function needKey(): CryptoKey {
  if (!vk) throw new Error("The vault is locked.");
  return vk;
}

/** Save one item (new: id omitted). Returns its id. */
export async function saveItem(id: string | null, next: Partial<Item>, opts: { quiet?: boolean; base?: number } = {}): Promise<string> {
  const key = needKey();
  const now = Date.now();
  const prev = id ? map.get(id)?.item : undefined;
  if (prev && opts.base !== undefined && prev.updated !== opts.base) throw new Error("This item was changed on another device while you edited it. Close, open it again and redo the change.");
  let item = prev ? withEdit(prev, next, now) : cleanItem({ ...next, source: next.source ?? "os", created: now, updated: now }, now);
  if (prev && opts.quiet) item = { ...item, updated: prev.updated }; // a star is not a change
  const itemId = id ?? C.newId();
  const data = await C.sealItem(key, itemId, item);
  await putSealed([{ id: itemId, data, deleted: false }]);
  if (vk !== key) return itemId;
  map.set(itemId, { id: itemId, item, revision: cursor });
  publish();
  return itemId;
}

export async function deleteItems(ids: string[]) {
  const key = needKey();
  const list = await Promise.all(ids.map(async (id) => ({ id, data: await C.sealItem(key, id, { deleted: true }), deleted: true })));
  await putSealed(list);
  if (vk !== key) return;
  ids.forEach((id) => map.delete(id));
  publish();
}

/** Import many (the LastPass file): duplicates of what is already saved are left out. */
export async function importItems(items: Item[], onProgress: (done: number, total: number) => void): Promise<{ added: number; duplicates: number }> {
  const key = needKey();
  const have = new Set([...map.values()].map((e) => sameKey(e.item)));
  const fresh: Item[] = [];
  for (const it of items) {
    const k = sameKey(it);
    if (have.has(k)) continue;
    have.add(k);
    fresh.push(it);
  }
  const sealed: { id: string; data: string; deleted: boolean; item: Item }[] = [];
  for (const item of fresh) {
    const id = C.newId();
    sealed.push({ id, data: await C.sealItem(key, id, item), deleted: false, item });
  }
  onProgress(0, sealed.length);
  await putSealed(
    sealed.map(({ id, data, deleted }) => ({ id, data, deleted })),
    (done) => onProgress(done, sealed.length),
  );
  if (vk !== key) return { added: sealed.length, duplicates: items.length - fresh.length };
  for (const s of sealed) map.set(s.id, { id: s.id, item: s.item, revision: cursor });
  publish();
  return { added: sealed.length, duplicates: items.length - fresh.length };
}

/** Earlier versions of one item (opened here). */
export async function versions(id: string): Promise<{ item: Item | null; deleted: boolean; savedAt: string; sealed: string }[]> {
  const key = needKey();
  const { versions } = await call<{ versions: { data: string; deleted: boolean; saved_at: string }[] }>(`/api/passwords?history=${id}`);
  return Promise.all(
    versions.map(async (v) => {
      try {
        const x = await C.openItem<Item & { deleted?: boolean }>(key, id, v.data);
        return { item: v.deleted || x.deleted ? null : cleanItem(x), deleted: v.deleted, savedAt: v.saved_at, sealed: v.data };
      } catch {
        return { item: null, deleted: v.deleted, savedAt: v.saved_at, sealed: v.data };
      }
    }),
  );
}

/** Bring back an earlier version (it becomes the current one; the current one goes into the versions). */
export async function restore(id: string, item: Item) {
  const key = needKey();
  const data = await C.sealItem(key, id, item);
  await putSealed([{ id, data, deleted: false }]);
  if (vk !== key) return;
  map.set(id, { id, item, revision: cursor });
  publish();
}

// ---------- devices ----------

export interface Device {
  id: string;
  name: string;
  created_at: string;
  last_seen_at: string | null;
  last_ip: string | null;
  revoked_at: string | null;
}
export interface VaultEvent {
  at: string;
  actor: string;
  action: string;
  detail: string | null;
  ip: string | null;
}
export const devices = () => call<{ devices: Device[]; events: VaultEvent[] }>("/api/passwords?devices=1");
export const pairDevice = (name: string) => post<{ id: string; token: string }>({ action: "pair", name });
export const revokeDevice = (id: string) => post({ action: "revoke", id });

// ---------- auto-lock ----------

let idleTimer: ReturnType<typeof setTimeout> | null = null;
let armed = false;
function bump() {
  if (idleTimer) clearTimeout(idleTimer);
  if (state.phase === "unlocked") idleTimer = setTimeout(lock, PAGE_LOCK_MS);
}
function armIdleLock() {
  bump();
  if (armed || typeof window === "undefined") return;
  armed = true;
  for (const ev of ["keydown", "pointerdown", "touchstart", "wheel"]) window.addEventListener(ev, bump, { passive: true, capture: true });
  // signed out (or another login) = locked at once
  onSession((s) => {
    if (!s || (state.email && s.user?.email?.toLowerCase() !== state.email)) lock();
  });
}
