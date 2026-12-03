// Server side of 2FA: keys are saved encrypted, one row per account in the store (table pm_kv, key `2fa:<id>`), and only
// ever leave the server as codes. Encryption: AES-256-GCM with TWOFA_ENCRYPTION_KEY (server only). The account id is
// bound in as associated data, so an encrypted key can't be moved onto another account.
// Losing TWOFA_ENCRYPTION_KEY = losing every saved key: never change it without re-encrypting every row.
import { createCipheriv, createDecipheriv, randomBytes, timingSafeEqual } from "node:crypto";
import type { DocStore } from "./store.ts";
import { base32Decode, byService, codesAt, type TotpParams, type TwoFaAccount } from "./twofa.ts";

export const PREFIX = "2fa:";
export const DELETED_PREFIX = "2fa-deleted:"; // a deleted account is kept here (not listed), so a mistake can be undone
export const docKey = (id: string) => `${PREFIX}${id}`;
export const MAX_ACCOUNTS = 1000; // one Supabase read returns at most 1000 rows

export interface Sealed {
  v: 1;
  iv: string;
  tag: string;
  data: string;
}

/** One saved account, as stored. `secret` is the encrypted key (base32 text), `backup` its encrypted backup codes. */
export interface StoredAccount extends TotpParams {
  id: string;
  service: string;
  name: string;
  secret: Sealed;
  backup?: Sealed;
  createdAt: string;
  createdBy: string;
  updatedAt?: string;
  updatedBy?: string;
  deletedAt?: string;
  deletedBy?: string;
}

export class KeyMissing extends Error {}

/** The 32-byte key from TWOFA_ENCRYPTION_KEY (base64 or hex). Throws KeyMissing when it isn't set or is malformed. */
export function encryptionKey(raw = process.env.TWOFA_ENCRYPTION_KEY): Buffer {
  const v = (raw || "").trim();
  const buf = /^[0-9a-f]{64}$/i.test(v) ? Buffer.from(v, "hex") : Buffer.from(v, "base64");
  if (buf.length !== 32) throw new KeyMissing("TWOFA_ENCRYPTION_KEY is missing or not 32 bytes.");
  return buf;
}

export function seal(plain: string, id: string, key: Buffer): Sealed {
  const iv = randomBytes(12);
  const c = createCipheriv("aes-256-gcm", key, iv);
  c.setAAD(Buffer.from(id, "utf8"));
  const data = Buffer.concat([c.update(plain, "utf8"), c.final()]);
  return { v: 1, iv: iv.toString("base64"), tag: c.getAuthTag().toString("base64"), data: data.toString("base64") };
}

export function unseal(s: Sealed, id: string, key: Buffer): string {
  const d = createDecipheriv("aes-256-gcm", key, Buffer.from(s.iv, "base64"));
  d.setAAD(Buffer.from(id, "utf8"));
  d.setAuthTag(Buffer.from(s.tag, "base64"));
  return Buffer.concat([d.update(Buffer.from(s.data, "base64")), d.final()]).toString("utf8");
}

export const newId = () => randomBytes(8).toString("hex");

// Backup codes are sealed with their own associated data, so a sealed key can't be passed off as backup codes or back.
const backupAad = (id: string) => `${id}:backup`;

/** Backup codes, encrypted like the key (a JSON list inside). Nothing to seal = undefined. */
export function sealBackup(codes: string[], id: string, key: Buffer): Sealed | undefined {
  return codes.length ? seal(JSON.stringify(codes), backupAad(id), key) : undefined;
}

/** The saved backup codes of an account ([] when there are none). Throws when they can't be opened. */
export function unsealBackup(a: Pick<StoredAccount, "id" | "backup">, key: Buffer): string[] {
  if (!a.backup) return [];
  const codes = JSON.parse(unseal(a.backup, backupAad(a.id), key));
  return Array.isArray(codes) ? codes.filter((c): c is string => typeof c === "string") : [];
}

/** True when two base32 keys are the same key (compared as bytes, in constant time). */
export function sameKey(a: string, b: string): boolean {
  const x = Buffer.from(base32Decode(a));
  const y = Buffer.from(base32Decode(b));
  return x.length === y.length && timingSafeEqual(x, y);
}

/** Every saved account (all `2fa:` rows in one query). */
export async function readAll(store: DocStore): Promise<StoredAccount[]> {
  const rows = await store.entries(PREFIX);
  return rows
    .map(([, v]) => v as StoredAccount)
    .filter((a) => a && typeof a.id === "string" && a.secret && typeof a.service === "string");
}

/** How many backup codes an account has (0 when none, or when they can't be opened). */
function backupCount(a: StoredAccount, key: Buffer): number {
  try {
    return unsealBackup(a, key).length;
  } catch {
    return 0;
  }
}

/** What the page gets for one account: the codes, never the key; how many backup codes, never the codes. */
export async function present(a: StoredAccount, key: Buffer, nowMs: number): Promise<TwoFaAccount> {
  const base = { id: a.id, service: a.service, name: a.name, digits: a.digits, period: a.period, algorithm: a.algorithm, createdBy: a.createdBy, createdAt: a.createdAt, backupCount: backupCount(a, key) };
  try {
    const codes = await codesAt(base32Decode(unseal(a.secret, a.id, key)), a, nowMs);
    return { ...base, ...codes };
  } catch {
    // a key that can't be opened (wrong TWOFA_ENCRYPTION_KEY, damaged row): listed, without a code
    return { ...base, code: "", next: "", until: nowMs + a.period * 1000 };
  }
}

export async function presentAll(accounts: StoredAccount[], key: Buffer, nowMs: number): Promise<TwoFaAccount[]> {
  return (await Promise.all(accounts.map((a) => present(a, key, nowMs)))).sort(byService);
}
