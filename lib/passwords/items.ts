// What one saved item is (inside its sealed box), the LastPass import, the password generator and the strength hint.
// Pure code: the web app, the Chrome extension and the tests share it.

export type ItemType = "login" | "note";
/** How an item's websites match a page: the whole site (any subdomain), this exact host, this exact address, never. */
export type MatchMode = "domain" | "host" | "exact" | "never";
export const MATCH_MODES: MatchMode[] = ["domain", "host", "exact", "never"];
export const MATCH_LABEL: Record<MatchMode, string> = { domain: "Whole site", host: "This host only", exact: "This address only", never: "Never fill" };

export interface PasswordHistory {
  password: string;
  /** When it stopped being the password (ms). */
  until: number;
}

/** One saved item, the plain form that only ever exists on a device after unlocking. */
export interface Item {
  v: 1;
  type: ItemType;
  name: string;
  urls: string[];
  username: string;
  password: string;
  /** A one-time code key: plain base32 or an otpauth:// link. */
  totp: string;
  notes: string;
  folder: string;
  fav: boolean;
  match: MatchMode;
  history: PasswordHistory[];
  created: number;
  updated: number;
  lastUsed: number;
  uses: number;
  source?: "lastpass" | "extension" | "os";
}

export const LIMITS = { name: 200, url: 2048, urls: 10, username: 500, password: 1000, totp: 600, notes: 20_000, folder: 200, history: 20 } as const;
/** A sealed item may not be bigger than this (the server refuses more). */
export const MAX_SEALED = 64 * 1024;

const str = (v: unknown, max: number) => (typeof v === "string" ? v.slice(0, max) : "");
const num = (v: unknown) => (typeof v === "number" && Number.isFinite(v) && v >= 0 ? Math.floor(v) : 0);

/** Any object -> a well-formed item (unknown fields dropped, every limit applied). */
export function cleanItem(raw: Partial<Item> | Record<string, unknown>, now = Date.now()): Item {
  const r = raw as Partial<Item>;
  const type: ItemType = r.type === "note" ? "note" : "login";
  const urls = (Array.isArray(r.urls) ? r.urls : [])
    .map((u) => str(u, LIMITS.url).trim())
    .filter(Boolean)
    .slice(0, LIMITS.urls);
  const history = (Array.isArray(r.history) ? r.history : [])
    .map((h) => ({ password: str(h?.password, LIMITS.password), until: num(h?.until) }))
    .filter((h) => h.password)
    .slice(0, LIMITS.history);
  return {
    v: 1,
    type,
    name: str(r.name, LIMITS.name).trim(),
    urls,
    username: str(r.username, LIMITS.username),
    password: str(r.password, LIMITS.password),
    totp: str(r.totp, LIMITS.totp).trim(),
    notes: str(r.notes, LIMITS.notes),
    folder: str(r.folder, LIMITS.folder).trim(),
    fav: r.fav === true,
    match: MATCH_MODES.includes(r.match as MatchMode) ? (r.match as MatchMode) : "domain",
    history,
    created: num(r.created) || now,
    updated: num(r.updated) || now,
    lastUsed: num(r.lastUsed),
    uses: num(r.uses),
    ...(r.source === "lastpass" || r.source === "extension" || r.source === "os" ? { source: r.source } : {}),
  };
}

/** The item after an edit: a changed password moves the old one into the history (newest first). */
export function withEdit(prev: Item, next: Partial<Item>, now = Date.now()): Item {
  const merged = cleanItem({ ...prev, ...next, created: prev.created, updated: now }, now);
  if (prev.password && merged.password !== prev.password) {
    merged.history = [{ password: prev.password, until: now }, ...prev.history.filter((h) => h.password !== merged.password)].slice(0, LIMITS.history);
  }
  return merged;
}

/** The title to show for an item: its name, else its website's host, else its username. */
export function titleOf(item: Pick<Item, "name" | "urls" | "username">): string {
  if (item.name) return item.name;
  const host = hostOf(item.urls[0] || "");
  return host || item.username || "Untitled";
}

/** The host of a typed address ("google.com/x" and "https://Google.com" both give "google.com"), or "". */
export function hostOf(url: string): string {
  const u = parseUrl(url);
  return u ? u.hostname.replace(/^www\./, "") : "";
}

/** A typed address as a URL: a missing scheme means https. Only http(s). */
export function parseUrl(raw: string): URL | null {
  const s = String(raw || "").trim();
  if (!s) return null;
  try {
    const u = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(s) ? s : `https://${s}`);
    return u.protocol === "http:" || u.protocol === "https:" ? u : null;
  } catch {
    return null;
  }
}

/** Search across name, websites, username, folder and notes (all words must match). */
export function matchesQuery(item: Item, query: string): boolean {
  const words = query.toLowerCase().split(/\s+/).filter(Boolean);
  if (!words.length) return true;
  const hay = `${item.name} ${item.urls.join(" ")} ${item.username} ${item.folder} ${item.type === "note" ? item.notes.slice(0, 500) : ""}`.toLowerCase();
  return words.every((w) => hay.includes(w));
}

/** Folders sorted, favourites first then by name. */
export function byTitle(a: Item, b: Item): number {
  return titleOf(a).localeCompare(titleOf(b), "en", { sensitivity: "base" }) || a.username.localeCompare(b.username);
}

// ---------- LastPass import ----------

/** RFC 4180 CSV: quoted fields, "" inside quotes, line breaks inside quotes, CRLF or LF, a BOM. */
export function parseCsv(text: string): string[][] {
  const rows: string[][] = [];
  let row: string[] = [];
  let field = "";
  let quoted = false;
  let i = text.charCodeAt(0) === 0xfeff ? 1 : 0;
  for (; i < text.length; i++) {
    const c = text[i];
    if (quoted) {
      if (c === '"') {
        if (text[i + 1] === '"') {
          field += '"';
          i++;
        } else quoted = false;
      } else field += c;
    } else if (c === '"' && field === "") quoted = true;
    else if (c === ",") {
      row.push(field);
      field = "";
    } else if (c === "\n" || c === "\r") {
      if (c === "\r" && text[i + 1] === "\n") i++;
      row.push(field);
      rows.push(row);
      row = [];
      field = "";
    } else field += c;
  }
  if (field !== "" || row.length) {
    row.push(field);
    rows.push(row);
  }
  return rows.filter((r) => !(r.length === 1 && r[0] === ""));
}

const ENTITIES: Record<string, string> = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'", "#39": "'", "#039": "'" };
/** LastPass exports from the browser extension write &amp; &lt; &gt; into names, notes and sometimes passwords. */
export function decodeEntities(s: string): string {
  return s.replace(/&(amp|lt|gt|quot|apos|#0?39);/g, (_, k: string) => ENTITIES[k] ?? _);
}
export const hasEntities = (s: string) => /&(amp|lt|gt|quot|apos|#0?39);/.test(s);

export interface ImportRow {
  item: Item;
  /** The row number in the file (the header is row 1). */
  line: number;
}
export interface ImportResult {
  rows: ImportRow[];
  logins: number;
  notes: number;
  folders: string[];
  withTotp: number;
  /** Passwords that contain &amp; and the like: LastPass may have written them that way. */
  entityPasswords: number;
  skipped: { line: number; why: string }[];
  error?: string;
}

/** LastPass's "Export > LastPass CSV File": url,username,password,totp,extra,name,grouping,fav (older files have no totp;
 *  the columns are found by name). Secure notes have the url http://sn and their text in extra. */
export function parseLastPass(text: string, opts: { decodePasswords?: boolean; now?: number } = {}): ImportResult {
  const now = opts.now ?? Date.now();
  const out: ImportResult = { rows: [], logins: 0, notes: 0, folders: [], withTotp: 0, entityPasswords: 0, skipped: [] };
  const table = parseCsv(text);
  if (!table.length) return { ...out, error: "The file is empty." };
  const head = table[0].map((h) => h.trim().toLowerCase());
  const col = (name: string) => head.indexOf(name);
  const c = { url: col("url"), username: col("username"), password: col("password"), totp: col("totp"), extra: col("extra"), name: col("name"), grouping: col("grouping"), fav: col("fav") };
  if (c.url < 0 || c.password < 0 || c.name < 0) {
    return { ...out, error: "This is not a LastPass export (the first line must name the columns url, username, password, name...). In LastPass: Advanced options > Export > LastPass CSV File." };
  }
  const folders = new Set<string>();
  for (let r = 1; r < table.length; r++) {
    const cells = table[r];
    const get = (i: number) => (i >= 0 && i < cells.length ? cells[i] : "");
    const line = r + 1;
    if (cells.length < head.length - 1) {
      out.skipped.push({ line, why: `It has ${cells.length} columns instead of ${head.length}.` });
      continue;
    }
    const url = get(c.url).trim();
    const isNote = url === "http://sn";
    let password = get(c.password);
    if (hasEntities(password)) {
      out.entityPasswords++;
      if (opts.decodePasswords) password = decodeEntities(password);
    }
    const folder = decodeEntities(get(c.grouping).trim()).replace(/\\/g, " / ");
    const item = cleanItem(
      {
        type: isNote ? "note" : "login",
        name: decodeEntities(get(c.name)),
        urls: isNote || !url || url === "http://" ? [] : [decodeEntities(url)],
        username: decodeEntities(get(c.username)),
        password,
        totp: get(c.totp).trim(),
        notes: decodeEntities(get(c.extra)),
        folder,
        fav: get(c.fav).trim() === "1",
        source: "lastpass",
        created: now,
        updated: now,
      },
      now,
    );
    if (!item.name && !item.urls.length && !item.username && !item.password && !item.notes) {
      out.skipped.push({ line, why: "The row is empty." });
      continue;
    }
    if (folder) folders.add(folder);
    if (item.totp) out.withTotp++;
    if (item.type === "note") out.notes++;
    else out.logins++;
    out.rows.push({ item, line });
  }
  out.folders = [...folders].sort((a, b) => a.localeCompare(b));
  return out;
}

/** A key that says "the same login" for duplicates: host + username + password (notes: name + text). */
export function sameKey(item: Item): string {
  if (item.type === "note") return `note|${item.name.toLowerCase()}|${item.notes}`;
  // a login with no website, username or password (a card number, a code in the notes) is told apart by its name + notes
  if (!item.urls.length && !item.username && !item.password) return `login||${item.name.toLowerCase()}|${item.notes}`;
  return `login|${hostOf(item.urls[0] || "")}|${item.username.toLowerCase()}|${item.password}`;
}

/** Back out to a LastPass-shaped CSV (to move to another manager; opens in any spreadsheet). */
export function toCsv(items: Item[]): string {
  const q = (s: string) => (/[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s);
  const lines = ["url,username,password,totp,extra,name,grouping,fav"];
  for (const it of items) {
    lines.push([it.type === "note" ? "http://sn" : it.urls[0] || "", it.username, it.password, it.totp, it.notes, it.name, it.folder, it.fav ? "1" : "0"].map(q).join(","));
  }
  return lines.join("\r\n") + "\r\n";
}

// ---------- the generator ----------

export interface GenOptions {
  length: number;
  digits: boolean;
  symbols: boolean;
}
export const GEN_DEFAULT: GenOptions = { length: 20, digits: true, symbols: true };
const LOWER = "abcdefghijkmnopqrstuvwxyz"; // no l
const UPPER = "ABCDEFGHJKLMNPQRSTUVWXYZ"; // no I, O
const DIGITS = "23456789"; // no 0, 1
const SYMBOLS = "!@#$%^&*-_=+?";

function pick(set: string): string {
  const limit = Math.floor(65536 / set.length) * set.length;
  const buf = new Uint16Array(1);
  for (;;) {
    globalThis.crypto.getRandomValues(buf);
    if (buf[0] < limit) return set[buf[0] % set.length];
  }
}

/** A random password: at least one of every chosen kind, no look-alike characters, never starting with a symbol. */
export function generatePassword(opts: Partial<GenOptions> = {}): string {
  const o = { ...GEN_DEFAULT, ...opts };
  const length = Math.max(8, Math.min(128, Math.floor(o.length) || GEN_DEFAULT.length));
  const sets = [LOWER, UPPER, ...(o.digits ? [DIGITS] : []), ...(o.symbols ? [SYMBOLS] : [])];
  const all = sets.join("");
  for (;;) {
    let s = pick(LOWER + UPPER);
    while (s.length < length) s += pick(all);
    if (sets.every((set) => [...s].some((ch) => set.includes(ch)))) return s;
  }
}

/** A rough strength hint (bits of guessing), for the master password and the item editor. */
export function strength(pw: string): { bits: number; label: "Weak" | "Fair" | "Good" | "Strong" } {
  if (!pw) return { bits: 0, label: "Weak" };
  let pool = 0;
  if (/[a-z]/.test(pw)) pool += 26;
  if (/[A-Z]/.test(pw)) pool += 26;
  if (/[0-9]/.test(pw)) pool += 10;
  if (/[^a-zA-Z0-9]/.test(pw)) pool += 20;
  const unique = new Set(pw).size;
  let bits = Math.log2(Math.max(pool, 2)) * Math.min(pw.length, unique * 2);
  if (/^(.)\1+$/.test(pw) || /^(?:password|qwerty|123456|letmein|welcome)/i.test(pw)) bits = Math.min(bits, 10);
  bits = Math.round(bits);
  return { bits, label: bits < 40 ? "Weak" : bits < 60 ? "Fair" : bits < 80 ? "Good" : "Strong" };
}

/** Reused passwords: password -> how many logins use it (only those used 2+ times). */
export function reusedPasswords(items: Item[]): Map<string, number> {
  const n = new Map<string, number>();
  for (const it of items) if (it.type === "login" && it.password) n.set(it.password, (n.get(it.password) || 0) + 1);
  for (const [k, v] of n) if (v < 2) n.delete(k);
  return n;
}
