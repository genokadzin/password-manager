// The vault's cryptography. Runs the same in the web app, the Chrome extension and Node
// (WebCrypto only, no packages). Nothing here ever talks to a server.
//
// The model is 1Password's "two-secret key derivation":
//   master password --PBKDF2-SHA256 (650,000 rounds, random salt)--> 32 bytes ┐
//   Secret Key (120 random bits, on each device + the Emergency Kit) --HKDF--> 32 bytes ┘ XOR = the unlock key
//   unlock key --AES-256-GCM--> wraps the vault key (32 random bytes, made once)
//   vault key  --AES-256-GCM--> every item, the item's id bound in as associated data
// The server only ever holds the salt, the wrapped vault key and the sealed items. A stolen database is useless without
// BOTH the master password and the Secret Key (the LastPass breach of 2022 was cracked offline from the password alone).
// Changing the master password re-wraps the vault key only; the items stay as they are.

export const KDF_ITERATIONS = 650_000;
export const ITEM_AAD = "pw-item:v1:";
const VAULT_KEY_AAD = "pw-vault-key:v1";
const SK_INFO = "pw-os secret key v1";
/** The Secret Key's version tag, printed in front of it. */
export const SK_PREFIX = "PW1";
/** 32 characters without I, O, 0 and 1, so a printed key can't be misread. */
export const SK_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
const SK_DATA_CHARS = 24; // 24 x 5 bits = 120 bits of randomness
const enc = new TextEncoder();
const dec = new TextDecoder();
/** Bytes on a plain ArrayBuffer (what WebCrypto takes). */
export type Bytes = Uint8Array<ArrayBuffer>;

export interface Kdf {
  alg: "pbkdf2-sha256";
  iterations: number;
  salt: string; // base64
}

export class WrongPassword extends Error {
  constructor() {
    super("Wrong master password or Secret Key.");
  }
}

const subtle = () => {
  const s = globalThis.crypto?.subtle;
  if (!s) throw new Error("This browser has no WebCrypto (the page must be opened over https).");
  return s;
};

export function randomBytes(n: number): Bytes {
  const b = new Uint8Array(n);
  globalThis.crypto.getRandomValues(b);
  return b;
}

export function b64(bytes: Uint8Array): string {
  let s = "";
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(s);
}
export function unb64(text: string): Bytes {
  const s = atob(text);
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
  return out;
}

// ---------- the Secret Key ----------

/** A random integer below n, without modulo bias. */
function randomBelow(n: number): number {
  const limit = Math.floor(256 / n) * n;
  for (;;) {
    const [x] = randomBytes(1);
    if (x < limit) return x % n;
  }
}

/** Luhn mod 32: catches every single wrong character and almost every swap of two neighbours. */
function checkChar(data: string): string {
  let factor = 2;
  let sum = 0;
  for (let i = data.length - 1; i >= 0; i--) {
    const addend = factor * SK_ALPHABET.indexOf(data[i]);
    sum += Math.floor(addend / 32) + (addend % 32);
    factor = factor === 2 ? 1 : 2;
  }
  return SK_ALPHABET[(32 - (sum % 32)) % 32];
}

/** A new Secret Key: "PW1-ABCDE-FGHJK-LMNPQ-RSTUV-WXYZ2" (24 random characters + 1 check character). */
export function newSecretKey(): string {
  let data = "";
  for (let i = 0; i < SK_DATA_CHARS; i++) data += SK_ALPHABET[randomBelow(32)];
  return formatSecretKey(data + checkChar(data));
}

function formatSecretKey(chars: string): string {
  return [SK_PREFIX, ...(chars.match(/.{1,5}/g) || [])].join("-");
}

/** A typed or pasted Secret Key in its one written form, or an error. Spaces, dashes and lowercase are fine. */
export function parseSecretKey(raw: string): { key: string } | { error: string } {
  let s = String(raw || "").toUpperCase().replace(/[^A-Z0-9]/g, "");
  if (s.startsWith(SK_PREFIX)) s = s.slice(SK_PREFIX.length);
  if (!s) return { error: "Type the Secret Key from your Emergency Kit." };
  if (s.length !== SK_DATA_CHARS + 1) return { error: `A Secret Key has ${SK_DATA_CHARS + 1} characters after PW1 (this one has ${s.length}).` };
  if ([...s].some((c) => !SK_ALPHABET.includes(c))) return { error: "A Secret Key never has the letters I, O or the digits 0, 1. Check the key." };
  if (checkChar(s.slice(0, -1)) !== s.slice(-1)) return { error: "This Secret Key has a typo. Check it against your Emergency Kit." };
  return { key: formatSecretKey(s) };
}

// ---------- keys ----------

export function newKdf(): Kdf {
  return { alg: "pbkdf2-sha256", iterations: KDF_ITERATIONS, salt: b64(randomBytes(16)) };
}

/** Our own minimum, so a vault from a tampered server can't come with a weak setting (the client always checks). */
export function validKdf(k: unknown): k is Kdf {
  const x = k as Kdf;
  return !!x && x.alg === "pbkdf2-sha256" && Number.isInteger(x.iterations) && x.iterations >= 600_000 && x.iterations <= 10_000_000 && typeof x.salt === "string" && unb64(x.salt).length >= 16;
}

/** The unlock key from the master password and the Secret Key (both needed). Slow on purpose (~0.5 s). */
export async function unlockKey(password: string, secretKey: string, kdf: Kdf): Promise<CryptoKey> {
  if (!validKdf(kdf)) throw new Error("The vault's settings look wrong. Nothing was unlocked.");
  const sk = parseSecretKey(secretKey);
  if ("error" in sk) throw new Error(sk.error);
  const s = subtle();
  const salt = unb64(kdf.salt);
  const pwBase = await s.importKey("raw", enc.encode(password.normalize("NFKC")), "PBKDF2", false, ["deriveBits"]);
  const pw = new Uint8Array(await s.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt, iterations: kdf.iterations }, pwBase, 256));
  const skBase = await s.importKey("raw", enc.encode(sk.key), "HKDF", false, ["deriveBits"]);
  const skBits = new Uint8Array(await s.deriveBits({ name: "HKDF", hash: "SHA-256", salt, info: enc.encode(SK_INFO) }, skBase, 256));
  const raw = new Uint8Array(32);
  for (let i = 0; i < 32; i++) raw[i] = pw[i] ^ skBits[i];
  pw.fill(0);
  skBits.fill(0);
  const key = await s.importKey("raw", raw, "AES-GCM", false, ["encrypt", "decrypt"]);
  raw.fill(0);
  return key;
}

async function seal(key: CryptoKey, plain: Bytes, aad: string): Promise<string> {
  const iv = randomBytes(12);
  const ct = new Uint8Array(await subtle().encrypt({ name: "AES-GCM", iv, additionalData: enc.encode(aad) }, key, plain));
  return `v1.${b64(iv)}.${b64(ct)}`;
}

async function open(key: CryptoKey, sealed: string, aad: string): Promise<Bytes> {
  const m = /^v1\.([A-Za-z0-9+/=]+)\.([A-Za-z0-9+/=]+)$/.exec(String(sealed || ""));
  if (!m) throw new Error("Not a sealed value.");
  return new Uint8Array(await subtle().decrypt({ name: "AES-GCM", iv: unb64(m[1]), additionalData: enc.encode(aad) }, key, unb64(m[2])));
}

/** A new vault key (raw bytes: the extension keeps them in Chrome's in-memory session storage while unlocked). */
export const newVaultKeyBytes = () => randomBytes(32);

export async function importVaultKey(raw: Bytes): Promise<CryptoKey> {
  if (raw.length !== 32) throw new Error("A vault key has 32 bytes.");
  return subtle().importKey("raw", raw, "AES-GCM", false, ["encrypt", "decrypt"]);
}

export const wrapVaultKey = (unlock: CryptoKey, raw: Bytes) => seal(unlock, raw, VAULT_KEY_AAD);

/** The vault key's raw bytes, or WrongPassword (the AES-GCM tag fails: wrong password or Secret Key). */
export async function unwrapVaultKey(unlock: CryptoKey, wrapped: string): Promise<Bytes> {
  try {
    return await open(unlock, wrapped, VAULT_KEY_AAD);
  } catch {
    throw new WrongPassword();
  }
}

/** One item sealed with the vault key; its id is bound in, so the server can't move a sealed item onto another id. */
export const sealItem = (vk: CryptoKey, id: string, value: unknown) => seal(vk, enc.encode(JSON.stringify(value)), ITEM_AAD + id);

export async function openItem<T = unknown>(vk: CryptoKey, id: string, sealed: string): Promise<T> {
  return JSON.parse(dec.decode(await open(vk, sealed, ITEM_AAD + id))) as T;
}

export async function sha256Hex(text: string): Promise<string> {
  const h = new Uint8Array(await subtle().digest("SHA-256", enc.encode(text)));
  return [...h].map((x) => x.toString(16).padStart(2, "0")).join("");
}

/** A random id for a new item (a v4 uuid, made on the device, so a sealed item never needs a second round trip). */
export function newId(): string {
  const b = randomBytes(16);
  b[6] = (b[6] & 0x0f) | 0x40;
  b[8] = (b[8] & 0x3f) | 0x80;
  const h = [...b].map((x) => x.toString(16).padStart(2, "0")).join("");
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
}
export const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
