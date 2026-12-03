// The server's side of the vault. It stores and hands out sealed boxes and never sees a password, a Secret Key or a
// vault key (it could not open anything even if it wanted to). Tables pw_* (supabase/schema.sql), service key, server
// only. Used by /api/passwords (the web app, a signed-in session) and /api/passwords/device (the Chrome extension, a
// device token).
import { MAX_SEALED } from "./items.ts";
import { UUID_RE } from "./crypto.ts";

function config() {
  const url = (process.env.SUPABASE_URL || process.env.NEXT_PUBLIC_SUPABASE_URL || "").replace(/\/+$/, "").replace(/\/rest\/v1$/, "");
  const key = process.env.SUPABASE_SERVICE_ROLE_KEY || "";
  if (!url || !key) throw new NotSetUp();
  return { url, key };
}

export class NotSetUp extends Error {
  constructor() {
    super("Passwords isn't set up on this server (no database).");
  }
}
export class Refused extends Error {
  constructor(message: string, readonly status = 400) {
    super(message);
  }
}

async function rest<T = unknown>(path: string, init: { method?: string; body?: unknown; prefer?: string } = {}): Promise<T> {
  const { url, key } = config();
  const res = await fetch(`${url}/rest/v1/${path}`, {
    method: init.method ?? "GET",
    headers: { apikey: key, Authorization: `Bearer ${key}`, "Content-Type": "application/json", ...(init.prefer ? { Prefer: init.prefer } : {}) },
    body: init.body === undefined ? undefined : JSON.stringify(init.body),
    cache: "no-store",
  });
  if (!res.ok) {
    const text = (await res.text()).slice(0, 300);
    if (res.status === 409 || /duplicate key/.test(text)) throw new Refused("It already exists.", 409);
    if (/another vault/.test(text)) throw new Refused("An item id belongs to another vault.", 409);
    throw new Error(`Database ${init.method ?? "GET"} ${path.split("?")[0]} failed (HTTP ${res.status})`); // never the body we sent
  }
  if (res.status === 204) return null as T;
  const text = await res.text();
  return (text ? JSON.parse(text) : null) as T;
}

const q = encodeURIComponent;

export interface VaultRow {
  owner: string;
  kdf: { alg: string; iterations: number; salt: string };
  wrapped_key: string;
  revision: number;
  created_at: string;
  updated_at: string;
}
export interface ItemRow {
  id: string;
  data: string;
  revision: number;
  deleted: boolean;
  updated_at?: string;
}
export interface DeviceRow {
  id: string;
  owner: string;
  name: string;
  created_at: string;
  last_seen_at: string | null;
  last_ip: string | null;
  revoked_at: string | null;
}

export async function getVault(owner: string): Promise<VaultRow | null> {
  const [v] = await rest<VaultRow[]>(`pw_vaults?owner=eq.${q(owner)}&select=owner,kdf,wrapped_key,revision,created_at,updated_at`);
  return v ?? null;
}

const SEALED_RE = /^v1\.[A-Za-z0-9+/=]{16,24}\.[A-Za-z0-9+/=]{24,}$/;
const validKdfShape = (k: unknown): k is VaultRow["kdf"] => {
  const x = k as VaultRow["kdf"];
  return !!x && x.alg === "pbkdf2-sha256" && Number.isInteger(x.iterations) && x.iterations >= 600_000 && x.iterations <= 10_000_000 && typeof x.salt === "string" && /^[A-Za-z0-9+/=]{22,64}$/.test(x.salt);
};

export async function createVault(owner: string, kdf: unknown, wrapped: unknown): Promise<VaultRow> {
  if (!validKdfShape(kdf)) throw new Refused("The key settings are not valid.");
  if (typeof wrapped !== "string" || !SEALED_RE.test(wrapped) || wrapped.length > 200) throw new Refused("The sealed vault key is not valid.");
  const rows = await rest<VaultRow[]>("pw_vaults", { method: "POST", body: { owner, kdf: { alg: kdf.alg, iterations: kdf.iterations, salt: kdf.salt }, wrapped_key: wrapped }, prefer: "return=representation" });
  return rows[0];
}

/** A new master password: the vault key sealed again. Only if nobody changed it meanwhile (`was` = the current seal). */
export async function rekeyVault(owner: string, kdf: unknown, wrapped: unknown, was: unknown): Promise<void> {
  if (!validKdfShape(kdf)) throw new Refused("The key settings are not valid.");
  if (typeof wrapped !== "string" || !SEALED_RE.test(wrapped) || wrapped.length > 200 || typeof was !== "string") throw new Refused("The sealed vault key is not valid.");
  const rows = await rest<VaultRow[]>(`pw_vaults?owner=eq.${q(owner)}&wrapped_key=eq.${q(was)}`, {
    method: "PATCH",
    body: { kdf: { alg: kdf.alg, iterations: kdf.iterations, salt: kdf.salt }, wrapped_key: wrapped, updated_at: new Date().toISOString() },
    prefer: "return=representation",
  });
  if (!rows.length) throw new Refused("The master password was changed somewhere else meanwhile. Reload and try again.", 409);
}

export const PAGE_ITEMS = 1000; // Supabase answers at most 1000 rows (db-max-rows): a page is exactly that, so "more" is right

/** Items changed after revision `since` (0 = a full copy: live items only; later = deleted ones too, so devices drop
 *  them), in (revision, id) order, one page. `after` = the last id of the previous page (one write can hold 500 items
 *  with the same revision). `more` = ask again with the last row's revision + id. */
export async function changesSince(owner: string, since: number, after?: string | null, full = since === 0): Promise<{ rows: ItemRow[]; more: boolean }> {
  const from = Math.max(0, Math.floor(since) || 0);
  if (after && !UUID_RE.test(after)) throw new Refused("Not a valid page.");
  const where = after ? `or=(revision.gt.${from},and(revision.eq.${from},id.gt.${after}))` : `revision=gt.${from}`;
  const rows = await rest<ItemRow[]>(`pw_items?owner=eq.${q(owner)}&${where}${full ? "&deleted=eq.false" : ""}&select=id,data,revision,deleted&order=revision.asc,id.asc&limit=${PAGE_ITEMS}`);
  return { rows, more: rows.length === PAGE_ITEMS };
}

export interface PutItem {
  id: string;
  data: string;
  deleted: boolean;
}
export const MAX_PUT = 500;

export function cleanPut(raw: unknown): PutItem[] {
  if (!Array.isArray(raw) || !raw.length) throw new Refused("No items.");
  if (raw.length > MAX_PUT) throw new Refused(`At most ${MAX_PUT} items at once.`);
  const seen = new Set<string>();
  return raw.map((x) => {
    const r = x as Record<string, unknown>;
    if (typeof r?.id !== "string" || !UUID_RE.test(r.id)) throw new Refused("An item id is not valid.");
    if (seen.has(r.id)) throw new Refused("The same item twice.");
    seen.add(r.id);
    if (typeof r.data !== "string" || !SEALED_RE.test(r.data) || r.data.length > MAX_SEALED) throw new Refused("A sealed item is not valid (or too big).");
    return { id: r.id, data: r.data, deleted: r.deleted === true };
  });
}

export async function putItems(owner: string, items: PutItem[]): Promise<number> {
  const r = await rest<number>("rpc/pw_put", { method: "POST", body: { p_owner: owner, p_items: items } });
  return Number(r);
}

export async function itemHistory(owner: string, id: string): Promise<{ data: string; deleted: boolean; revision: number; saved_at: string }[]> {
  if (!UUID_RE.test(id)) throw new Refused("Which item?");
  return rest(`pw_item_history?owner=eq.${q(owner)}&item_id=eq.${id}&select=data,deleted,revision,saved_at&order=id.desc&limit=50`);
}

// ---------- devices ----------

function tokenBytes(): string {
  const b = new Uint8Array(32);
  crypto.getRandomValues(b);
  return Buffer.from(b).toString("base64url");
}
async function hashToken(token: string): Promise<string> {
  const h = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(token)));
  return Buffer.from(h).toString("hex");
}

/** A new paired browser. The token is returned once (only its hash is stored). */
export async function pairDevice(owner: string, name: string): Promise<{ id: string; token: string }> {
  const clean = name.replace(/[\u0000-\u001f]/g, "").trim().slice(0, 60) || "Chrome";
  const n = await rest<DeviceRow[]>(`pw_devices?owner=eq.${q(owner)}&revoked_at=is.null&select=id`);
  if (n.length >= 20) throw new Refused("20 browsers are paired already. Remove one first.");
  const token = `pwd_${tokenBytes()}`;
  const [row] = await rest<DeviceRow[]>("pw_devices", { method: "POST", body: { owner, name: clean, token_hash: await hashToken(token) }, prefer: "return=representation" });
  return { id: row.id, token };
}

export async function listDevices(owner: string): Promise<DeviceRow[]> {
  return rest(`pw_devices?owner=eq.${q(owner)}&select=id,owner,name,created_at,last_seen_at,last_ip,revoked_at&order=created_at.desc&limit=50`);
}

export async function revokeDevice(owner: string, id: string): Promise<void> {
  if (!UUID_RE.test(id) && !/^[0-9a-f-]{36}$/.test(id)) throw new Refused("Which browser?");
  await rest(`pw_devices?owner=eq.${q(owner)}&id=eq.${id}&revoked_at=is.null`, { method: "PATCH", body: { revoked_at: new Date().toISOString() } });
}

// A short cache, so a burst of extension calls checks the token once (a revoke reaches every server within 30 s).
const deviceCache = new Map<string, { dev: DeviceRow; until: number }>();

/** The paired, not revoked browser that owns this token, or null. Marks it seen (at most every 5 minutes). */
export async function deviceFor(token: string, ip: string): Promise<DeviceRow | null> {
  if (!/^pwd_[A-Za-z0-9_-]{43}$/.test(token)) return null;
  const hash = await hashToken(token);
  const hit = deviceCache.get(hash);
  if (hit && hit.until > Date.now()) return hit.dev;
  const [dev] = await rest<DeviceRow[]>(`pw_devices?token_hash=eq.${hash}&revoked_at=is.null&select=id,owner,name,created_at,last_seen_at,last_ip,revoked_at`);
  if (!dev) return null;
  if (!dev.last_seen_at || Date.now() - Date.parse(dev.last_seen_at) > 5 * 60_000 || dev.last_ip !== ip) {
    await rest(`pw_devices?id=eq.${dev.id}`, { method: "PATCH", body: { last_seen_at: new Date().toISOString(), last_ip: ip.slice(0, 64) } }).catch(() => {});
  }
  if (deviceCache.size > 200) deviceCache.clear();
  deviceCache.set(hash, { dev, until: Date.now() + 30_000 });
  return dev;
}

export function forgetDevices() {
  deviceCache.clear();
}

// ---------- the log ----------

export async function logEvent(owner: string, actor: string, action: string, detail: string | null, ip: string): Promise<void> {
  await rest("pw_events", { method: "POST", body: { owner, actor: actor.slice(0, 80), action, detail: detail?.slice(0, 200) ?? null, ip: ip.slice(0, 64) } }).catch(() => {});
}

export async function listEvents(owner: string): Promise<{ at: string; actor: string; action: string; detail: string | null; ip: string | null }[]> {
  return rest(`pw_events?owner=eq.${q(owner)}&select=at,actor,action,detail,ip&order=at.desc&limit=60`);
}

export const clientIp = (req: Request) => (req.headers.get("x-forwarded-for") || "").split(",")[0].trim() || req.headers.get("x-real-ip") || "";
