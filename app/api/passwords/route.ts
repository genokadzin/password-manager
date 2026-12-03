// The web app's side of the vault. Only signed-in users on ALLOWED_EMAILS; each login has its own vault. Every value here
// is sealed on the device; the server can't open any of it.
//   GET  ?head=1                     the vault only (salt + sealed vault key: the lock screen)
//   GET  ?since=<rev>[&after=<id>]   the vault (salt + sealed vault key) and the items changed after <rev> (one page)
//   GET  ?devices=1                  the paired browsers + the access log
//   GET  ?history=<item id>          the earlier sealed versions of one item
//   POST {action: "create", kdf, wrapped_key}            make the vault (once)
//   POST {action: "put", items: [{id, data, deleted}]}   save items (one revision)
//   POST {action: "rekey", kdf, wrapped_key, was}        a new master password (the vault key sealed again)
//   POST {action: "pair", name}                          a new browser for the extension: its token, shown once
//   POST {action: "revoke", id}                          unpair a browser
import { NextRequest, NextResponse } from "next/server";
import { authorize } from "@/lib/auth/server";
import { changesSince, cleanPut, clientIp, createVault, forgetDevices, getVault, itemHistory, listDevices, listEvents, logEvent, NotSetUp, pairDevice, putItems, rekeyVault, Refused, revokeDevice } from "@/lib/passwords/server";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";
export const maxDuration = 30;

const NO_STORE = { "Cache-Control": "no-store" };
const fail = (error: string, status = 400) => NextResponse.json({ error }, { status, headers: NO_STORE });
const ok = (data: unknown) => NextResponse.json(data, { headers: NO_STORE });
const MAX_BODY = 4 * 1024 * 1024;

async function owner(req: NextRequest): Promise<{ email: string } | { res: NextResponse }> {
  const r = await authorize(req);
  if ("status" in r) return { res: fail(r.error, r.status) };
  return { email: r.who.email };
}

function failed(err: unknown, what: string) {
  if (err instanceof Refused) return fail(err.message, err.status);
  if (err instanceof NotSetUp) return fail(err.message, 503);
  console.error(`Passwords ${what} failed:`, err instanceof Error ? err.message : "unknown error"); // never a body
  return fail(`Passwords could not ${what}. Try again.`, 503);
}

export async function GET(req: NextRequest) {
  const me = await owner(req);
  if ("res" in me) return me.res;
  const p = req.nextUrl.searchParams;
  try {
    if (p.get("devices") === "1") {
      const [devices, events] = await Promise.all([listDevices(me.email), listEvents(me.email)]);
      return ok({ devices, events });
    }
    const hist = p.get("history");
    if (hist) return ok({ versions: await itemHistory(me.email, hist) });
    const vault = await getVault(me.email);
    if (!vault) return ok({ vault: null, items: [], more: false });
    const meta = { kdf: vault.kdf, wrapped_key: vault.wrapped_key, revision: vault.revision, created_at: vault.created_at };
    if (p.get("head") === "1") return ok({ vault: meta, items: [], more: false }); // the lock screen needs no items
    const since = Math.max(0, Number(p.get("since")) || 0);
    const { rows, more } = await changesSince(me.email, since, p.get("after"));
    if (since === 0 && !p.get("after")) await logEvent(me.email, "web", "read", `${rows.length} items`, clientIp(req));
    return ok({ vault: meta, items: rows, more });
  } catch (err) {
    return failed(err, "load");
  }
}

export async function POST(req: NextRequest) {
  const me = await owner(req);
  if ("res" in me) return me.res;
  if (Number(req.headers.get("content-length")) > MAX_BODY) return fail("Too big at once. Send fewer items.", 413);
  let body: Record<string, unknown>;
  try {
    const text = await req.text();
    if (text.length > MAX_BODY) return fail("Too big at once. Send fewer items.", 413);
    body = JSON.parse(text);
    if (!body || typeof body !== "object" || Array.isArray(body)) throw new Error();
  } catch {
    return fail("Not valid JSON.");
  }
  const ip = clientIp(req);
  try {
    switch (body.action) {
      case "create": {
        const v = await createVault(me.email, body.kdf, body.wrapped_key);
        await logEvent(me.email, "web", "created", null, ip);
        return ok({ vault: { kdf: v.kdf, wrapped_key: v.wrapped_key, revision: v.revision, created_at: v.created_at } });
      }
      case "put": {
        const items = cleanPut(body.items);
        const revision = await putItems(me.email, items);
        await logEvent(me.email, "web", "saved", `${items.length} item${items.length === 1 ? "" : "s"}${items.some((i) => i.deleted) ? ` (${items.filter((i) => i.deleted).length} deleted)` : ""}`, ip);
        return ok({ revision });
      }
      case "rekey": {
        await rekeyVault(me.email, body.kdf, body.wrapped_key, body.was);
        await logEvent(me.email, "web", "rekeyed", "new master password", ip);
        return ok({ done: true });
      }
      case "pair": {
        if (!(await getVault(me.email))) return fail("Make the vault first.", 409);
        const d = await pairDevice(me.email, typeof body.name === "string" ? body.name : "Chrome");
        await logEvent(me.email, "web", "paired", typeof body.name === "string" ? body.name.slice(0, 60) : "Chrome", ip);
        return ok(d);
      }
      case "revoke": {
        if (typeof body.id !== "string") return fail("Which browser?");
        await revokeDevice(me.email, body.id);
        forgetDevices();
        await logEvent(me.email, "web", "revoked", body.id, ip);
        return ok({ done: true });
      }
      default:
        return fail("Unknown action.");
    }
  } catch (err) {
    return failed(err, "save");
  }
}
