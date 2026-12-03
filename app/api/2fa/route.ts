import { NextRequest, NextResponse } from "next/server";
import { getStore, StoreMissing } from "@/lib/store";
import { authorize } from "@/lib/auth/server";
import { cleanBackupCodes, cleanText, parseKeyInput } from "@/lib/twofa";
import { DELETED_PREFIX, docKey, encryptionKey, KeyMissing, MAX_ACCOUNTS, newId, present, presentAll, readAll, sameKey, seal, sealBackup, unseal, unsealBackup, type StoredAccount } from "@/lib/twofa-server";

export const dynamic = "force-dynamic";

// 2FA: saved 2FA keys, encrypted, one row per account (`2fa:<id>`). The page gets the codes, never a key: GET = every
// account with its current and next code, POST = add, PATCH = edit, DELETE = remove (kept as `2fa-deleted:<id>` so it
// can be restored). Backup codes (up to 5, encrypted too) are never in the list, only their count: GET ?backup=<id>.

const MAX_BODY = 8 * 1024;
const writable = () => true;
const json = (body: unknown, status = 200) => NextResponse.json(body, { status, headers: { "Cache-Control": "no-store" } });
const NOT_SET_UP = "2FA isn't set up on this server yet (TWOFA_ENCRYPTION_KEY).";

/** The signed-in person (ALLOWED_EMAILS), or the response to send. */
async function asMember(req: NextRequest): Promise<{ me: { email: string } } | { res: NextResponse }> {
  const r = await authorize(req);
  if ("status" in r) return { res: json({ error: r.error }, r.status) };
  return { me: { email: r.who.email } };
}
const actorName = (me: { email: string }) => me.email.split("@")[0];

async function readBody(req: NextRequest): Promise<Record<string, unknown> | null> {
  if (Number(req.headers.get("content-length")) > MAX_BODY) return null;
  const text = await req.text();
  if (text.length > MAX_BODY) return null;
  try {
    const v = JSON.parse(text);
    return v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}

const validId = (v: unknown): v is string => typeof v === "string" && /^[0-9a-f]{16}$/.test(v);

function failed(err: unknown, what: string) {
  if (err instanceof KeyMissing) return json({ error: NOT_SET_UP }, 503);
  if (err instanceof StoreMissing) return json({ error: err.message }, 503);
  console.error(`2FA ${what} failed:`, err instanceof Error ? err.message : "unknown error"); // never the body: it can hold a key
  return json({ error: `2FA could not ${what}. Try again.` }, 503);
}

/** Another account that already has this key (compared after opening each saved key), or null. */
function duplicateOf(all: StoredAccount[], key: string, enc: Buffer, except?: string): StoredAccount | null {
  for (const a of all) {
    if (a.id === except) continue;
    try {
      if (sameKey(unseal(a.secret, a.id, enc), key)) return a;
    } catch {
      /* a row that can't be opened can't be a duplicate we know of */
    }
  }
  return null;
}

/** Every account with its codes: { accounts, now, writable }. With ?backup=<id>: that account's backup codes { codes }. */
export async function GET(req: NextRequest) {
  const a = await asMember(req);
  if ("res" in a) return a.res;
  const backupOf = req.nextUrl.searchParams.get("backup");
  if (backupOf !== null) {
    if (!validId(backupOf)) return json({ error: "Which account?" }, 400);
    try {
      const enc = encryptionKey();
      const acc = (await getStore().get(docKey(backupOf))) as StoredAccount | null;
      if (!acc) return json({ error: "This account is gone. Reload the page." }, 404);
      try {
        return json({ codes: unsealBackup(acc, enc) });
      } catch {
        return json({ error: "The backup codes can't be opened." }, 503);
      }
    } catch (err) {
      return failed(err, "load the backup codes");
    }
  }
  try {
    const enc = encryptionKey();
    const now = Date.now();
    const accounts = await presentAll(await readAll(getStore()), enc, now);
    return json({ accounts, now, writable: writable() });
  } catch (err) {
    return failed(err, "load");
  }
}

/** Add one: { service, name, key, backup? } (key = the plain key or the otpauth:// text of the QR code; backup = up to 5 codes). */
export async function POST(req: NextRequest) {
  const a = await asMember(req);
  if ("res" in a) return a.res;
  if (!writable()) return json({ error: "This copy of the site has no database." }, 503);
  const body = await readBody(req);
  if (!body) return json({ error: "Send service, name and key." }, 400);
  const parsed = parseKeyInput(String(body.key ?? ""));
  if ("error" in parsed) return json({ error: parsed.error, field: "key" }, 400);
  const service = cleanText(body.service || parsed.issuer, "service");
  if (typeof service !== "string") return json({ error: service.error, field: "service" }, 400);
  const name = cleanText(body.name || parsed.account, "name");
  if (typeof name !== "string") return json({ error: name.error, field: "name" }, 400);
  const backup = body.backup === undefined ? [] : cleanBackupCodes(body.backup);
  if (!Array.isArray(backup)) return json({ error: backup.error, field: "backup" }, 400);
  try {
    const enc = encryptionKey();
    const store = getStore();
    const all = await readAll(store);
    if (all.length >= MAX_ACCOUNTS) return json({ error: `2FA holds up to ${MAX_ACCOUNTS} accounts.` }, 400);
    const dup = duplicateOf(all, parsed.key, enc);
    if (dup) return json({ error: `This key is already saved as ${dup.service} ${dup.name}.`, field: "key" }, 409);
    const id = newId();
    const now = new Date().toISOString();
    const doc: StoredAccount = {
      id,
      service,
      name,
      digits: parsed.digits,
      period: parsed.period,
      algorithm: parsed.algorithm,
      secret: seal(parsed.key, id, enc),
      createdAt: now,
      createdBy: actorName(a.me),
    };
    const sealedBackup = sealBackup(backup, id, enc);
    if (sealedBackup) doc.backup = sealedBackup;
    await store.put(docKey(id), doc);
    return json({ account: await present(doc, enc, Date.now()), now: Date.now() }, 201);
  } catch (err) {
    return failed(err, "save");
  }
}

/** Edit one: { id, service?, name?, key?, backup? } (no key = keep the saved one; backup = the new list, [] = none). */
export async function PATCH(req: NextRequest) {
  const a = await asMember(req);
  if ("res" in a) return a.res;
  if (!writable()) return json({ error: "This copy of the site has no database." }, 503);
  const body = await readBody(req);
  if (!body || !validId(body.id)) return json({ error: "Which account?" }, 400);
  try {
    const enc = encryptionKey();
    const store = getStore();
    const prev = (await store.get(docKey(body.id))) as StoredAccount | null;
    if (!prev) return json({ error: "This account is gone. Reload the page." }, 404);
    const next: StoredAccount = { ...prev };
    if ("service" in body) {
      const v = cleanText(body.service, "service");
      if (typeof v !== "string") return json({ error: v.error, field: "service" }, 400);
      next.service = v;
    }
    if ("name" in body) {
      const v = cleanText(body.name, "name");
      if (typeof v !== "string") return json({ error: v.error, field: "name" }, 400);
      next.name = v;
    }
    if (typeof body.key === "string" && body.key.trim()) {
      const parsed = parseKeyInput(body.key);
      if ("error" in parsed) return json({ error: parsed.error, field: "key" }, 400);
      const dup = duplicateOf(await readAll(store), parsed.key, enc, prev.id);
      if (dup) return json({ error: `This key is already saved as ${dup.service} ${dup.name}.`, field: "key" }, 409);
      Object.assign(next, { digits: parsed.digits, period: parsed.period, algorithm: parsed.algorithm, secret: seal(parsed.key, prev.id, enc) });
    }
    if ("backup" in body) {
      const codes = cleanBackupCodes(body.backup);
      if (!Array.isArray(codes)) return json({ error: codes.error, field: "backup" }, 400);
      const sealedBackup = sealBackup(codes, prev.id, enc);
      if (sealedBackup) next.backup = sealedBackup;
      else delete next.backup;
    }
    next.updatedAt = new Date().toISOString();
    next.updatedBy = actorName(a.me);
    await store.put(docKey(prev.id), next);
    return json({ account: await present(next, enc, Date.now()), now: Date.now() });
  } catch (err) {
    return failed(err, "save");
  }
}

/** Remove one: ?id=<id>. The account is kept under 2fa-deleted:<id> (not listed) so it can be restored by hand. */
export async function DELETE(req: NextRequest) {
  const a = await asMember(req);
  if ("res" in a) return a.res;
  if (!writable()) return json({ error: "This copy of the site has no database." }, 503);
  const id = req.nextUrl.searchParams.get("id");
  if (!validId(id)) return json({ error: "Which account?" }, 400);
  try {
    const store = getStore();
    const prev = (await store.get(docKey(id))) as StoredAccount | null;
    if (!prev) return json({ ok: true });
    await store.put(`${DELETED_PREFIX}${id}`, { ...prev, deletedAt: new Date().toISOString(), deletedBy: actorName(a.me) });
    await store.delete(docKey(id));
    return json({ ok: true });
  } catch (err) {
    return failed(err, "delete");
  }
}
