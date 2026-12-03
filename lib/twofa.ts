// 2FA codes. The 6-digit codes of an authenticator app are TOTP (RFC 6238): HMAC(secret key, current 30-second window),
// cut to 6 digits. Whoever has the key makes the same code. This file is the math and the parsing, shared by the page (a
// live check while typing a new key) and the server (the codes of saved keys). WebCrypto only: browser and Node alike.

export const ALGORITHMS = ["SHA1", "SHA256", "SHA512"] as const;
export type Algorithm = (typeof ALGORITHMS)[number];

/** How to make the codes of one key. Almost every service: 6 digits, 30 seconds, SHA1. */
export interface TotpParams {
  digits: number;
  period: number;
  algorithm: Algorithm;
}
export const DEFAULT_PARAMS: TotpParams = { digits: 6, period: 30, algorithm: "SHA1" };

/** A saved account as the page sees it: never the key itself, only its codes. */
export interface TwoFaAccount extends TotpParams {
  id: string;
  service: string;
  name: string;
  /** The code of the current window, the next window's code, and when the current one stops (ms since 1970). */
  code: string;
  next: string;
  until: number;
  createdBy?: string;
  createdAt?: string;
  /** How many backup codes are saved (the codes themselves come only on request: GET /api/2fa?backup=<id>). */
  backupCount?: number;
}

export const LIMITS = { service: 60, name: 120, key: 600, backup: 40 } as const;

/**
 * Backup codes: the one-time
 * codes a service hands out next to the key (Instagram, Google: "1234 5678"). Up to 5 per account, saved encrypted.
 */
export const BACKUP_SLOTS = 5;

/** One backup code as typed: spaces collapsed, trimmed. Empty = "" (an empty slot). */
export function cleanBackupCode(raw: string): string {
  return String(raw ?? "").replace(/\s+/g, " ").trim();
}

/**
 * What people paste into a backup code box: one code, or the whole list the service shows (one per line, with
 * commas, numbered "1. 1234 5678"). Returns the codes in order. Codes written as "12345678 23456789" on one line
 * are split at the spaces; "1234 5678" (Instagram's own look) stays one code.
 */
export function splitBackupPaste(text: string): string[] {
  const chunks = String(text ?? "")
    .split(/[\r\n,;\t]+|\s{2,}/)
    .map((c) => cleanBackupCode(c.replace(/^\s*(?:#?\d{1,2}[.)]|#\d{1,2}:?)\s+/, "")))
    .filter(Boolean);
  if (chunks.length === 1) {
    const words = chunks[0].split(" ");
    if (words.length > 1 && words.every((w) => w.length >= 6)) return words;
  }
  return chunks;
}

/** The backup codes to save: up to 5, empty slots dropped, letters / digits / spaces / dashes only. */
export function cleanBackupCodes(raw: unknown): string[] | { error: string } {
  if (!Array.isArray(raw)) return { error: "Send the backup codes as a list." };
  const codes = raw.map((c) => (typeof c === "string" ? cleanBackupCode(c) : null));
  if (codes.some((c) => c === null)) return { error: "Send the backup codes as text." };
  const filled = (codes as string[]).filter(Boolean);
  if (filled.length > BACKUP_SLOTS) return { error: `Up to ${BACKUP_SLOTS} backup codes.` };
  if (filled.some((c) => c.length > LIMITS.backup)) return { error: `A backup code is up to ${LIMITS.backup} characters.` };
  if (filled.some((c) => !/^[A-Za-z0-9][A-Za-z0-9 ._-]*$/.test(c))) return { error: "A backup code has only letters, digits, spaces and dashes." };
  return filled;
}

const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/** A key as people paste it ("jbsw y3dp ehpk 3pxp", with dashes, lowercase, "=" padding) -> canonical base32, or null. */
export function cleanKey(raw: string): string | null {
  const key = String(raw ?? "").toUpperCase().replace(/[\s-]+/g, "").replace(/=+$/, "");
  if (!/^[A-Z2-7]+$/.test(key)) return null;
  // 16 characters = 80 bits, the shortest key real services hand out; 2FA keys are never longer than a few hundred.
  if (key.length < 16 || key.length > 256) return null;
  return key;
}

export function base32Decode(key: string): Uint8Array {
  const out: number[] = [];
  let bits = 0;
  let value = 0;
  for (const ch of key) {
    const v = B32.indexOf(ch);
    if (v < 0) throw new Error("Not base32");
    value = (value << 5) | v;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return new Uint8Array(out);
}

export function base32Encode(bytes: Uint8Array): string {
  let out = "";
  let bits = 0;
  let value = 0;
  for (const b of bytes) {
    value = (value << 8) | b;
    bits += 8;
    while (bits >= 5) {
      out += B32[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += B32[(value << (5 - bits)) & 31];
  return out;
}

/** What a pasted key or QR link holds. */
export interface ParsedKey extends TotpParams {
  key: string;
  issuer?: string;
  account?: string;
}

/**
 * Reads what people paste in the Key box: a plain key ("JBSW Y3DP EHPK 3PXP") or the text inside the QR code
 * ("otpauth://totp/Instagram:kadzin?secret=...&issuer=Instagram"). Returns the reason when it isn't usable.
 */
export function parseKeyInput(raw: string): ParsedKey | { error: string } {
  const text = String(raw ?? "").trim();
  if (!text) return { error: "Paste the key." };
  if (text.length > LIMITS.key) return { error: "That is too long for a 2FA key." };
  if (/^otpauth-migration:/i.test(text)) return { error: "That is a Google Authenticator export. Paste each account's own key instead." };
  if (/^otpauth:/i.test(text)) {
    let url: URL;
    try {
      url = new URL(text);
    } catch {
      return { error: "That QR link can't be read." };
    }
    if (url.host.toLowerCase() !== "totp") return { error: "Only time-based codes (TOTP) work here, this link is a counter one." };
    const p = url.searchParams;
    const key = cleanKey(p.get("secret") || "");
    if (!key) return { error: "The QR link has no valid key in it." };
    const label = decodeURIComponent(url.pathname.replace(/^\/+/, ""));
    const [labelIssuer, labelAccount] = label.includes(":") ? [label.slice(0, label.indexOf(":")), label.slice(label.indexOf(":") + 1)] : ["", label];
    const digits = Number(p.get("digits") || 6);
    const period = Number(p.get("period") || 30);
    const algorithm = (p.get("algorithm") || "SHA1").toUpperCase().replace("-", "");
    if (![6, 7, 8].includes(digits)) return { error: "Codes must be 6 to 8 digits." };
    if (!Number.isInteger(period) || period < 15 || period > 120) return { error: "The code period must be 15 to 120 seconds." };
    if (!(ALGORITHMS as readonly string[]).includes(algorithm)) return { error: "Unknown code type in the QR link." };
    return {
      key,
      digits,
      period,
      algorithm: algorithm as Algorithm,
      issuer: (p.get("issuer") || labelIssuer).trim().slice(0, LIMITS.service) || undefined,
      account: labelAccount.trim().slice(0, LIMITS.name) || undefined,
    };
  }
  const key = cleanKey(text);
  if (!key) {
    const compact = text.replace(/[\s-]+/g, "").replace(/=+$/, "");
    if (/[^A-Za-z2-7]/.test(compact)) return { error: "A key has only letters A to Z and digits 2 to 7." };
    return { error: compact.length < 16 ? "That key is too short, it needs at least 16 characters." : "That key is too long." };
  }
  return { key, ...DEFAULT_PARAMS };
}

const HASH: Record<Algorithm, string> = { SHA1: "SHA-1", SHA256: "SHA-256", SHA512: "SHA-512" };

/** The code for one window (counter = seconds since 1970 / period). RFC 4226 dynamic truncation. */
export async function hotp(secret: Uint8Array, counter: number, digits = 6, algorithm: Algorithm = "SHA1"): Promise<string> {
  const msg = new Uint8Array(8);
  let c = counter;
  for (let i = 7; i >= 0; i--) {
    msg[i] = c % 256;
    c = Math.floor(c / 256);
  }
  const key = await crypto.subtle.importKey("raw", secret as BufferSource, { name: "HMAC", hash: HASH[algorithm] }, false, ["sign"]);
  const h = new Uint8Array(await crypto.subtle.sign("HMAC", key, msg));
  const o = h[h.length - 1] & 0x0f;
  const bin = ((h[o] & 0x7f) << 24) | (h[o + 1] << 16) | (h[o + 2] << 8) | h[o + 3];
  return String(bin % 10 ** digits).padStart(digits, "0");
}

/** The current code, the next one, and when the current one stops. */
export async function codesAt(secret: Uint8Array, params: TotpParams, nowMs: number): Promise<{ code: string; next: string; until: number }> {
  const step = params.period * 1000;
  const counter = Math.floor(nowMs / step);
  const [code, next] = await Promise.all([hotp(secret, counter, params.digits, params.algorithm), hotp(secret, counter + 1, params.digits, params.algorithm)]);
  return { code, next, until: (counter + 1) * step };
}

/** "123456" -> "123 456" (8 digits: "1234 5678"), easier to read off a screen. */
export function spaced(code: string): string {
  const half = Math.ceil(code.length / 2);
  return code.length > 4 ? `${code.slice(0, half)} ${code.slice(half)}` : code;
}

/** Services people pick most (the Service box suggests them). */
export const SERVICES = ["Instagram", "Facebook", "TikTok", "YouTube", "Google", "X", "LinkedIn", "Threads", "Apple", "Microsoft", "GitHub", "Vercel", "Supabase", "Stripe", "PayPal", "Amazon", "Dropbox", "Notion"];

/** Which platform logo a service gets (the rest get their first letter). */
export function serviceLogo(service: string): "instagram" | "facebook" | "tiktok" | "youtube" | "x" | "linkedin" | "threads" | null {
  const s = service.trim().toLowerCase();
  if (s.startsWith("instagram") || s === "ig") return "instagram";
  if (s.startsWith("facebook") || s === "fb" || s.startsWith("meta")) return "facebook";
  if (s.startsWith("tiktok")) return "tiktok";
  if (s.startsWith("youtube")) return "youtube";
  if (s === "x" || s.startsWith("twitter") || s.startsWith("x.com")) return "x";
  if (s.startsWith("linkedin")) return "linkedin";
  if (s.startsWith("threads")) return "threads";
  return null;
}

/** Text fields of an account: trimmed, required, within limits. */
export function cleanText(raw: unknown, what: "service" | "name"): string | { error: string } {
  if (typeof raw !== "string" || !raw.trim()) return { error: what === "service" ? "Which service is it for?" : "Which account is it? A username or an email." };
  const v = raw.trim().replace(/\s+/g, " ");
  if (v.length > LIMITS[what]) return { error: `${what === "service" ? "Service" : "Account"} is up to ${LIMITS[what]} characters.` };
  return v;
}

/** The list order: by service, then account name. */
export function byService(a: Pick<TwoFaAccount, "service" | "name">, b: Pick<TwoFaAccount, "service" | "name">): number {
  return a.service.localeCompare(b.service, "en", { sensitivity: "base" }) || a.name.localeCompare(b.name, "en", { sensitivity: "base" });
}
