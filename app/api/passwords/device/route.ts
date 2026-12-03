// The Chrome extension's side. No session here: the extension holds a device token made on the Security page ("Connect
// this browser"), and that token reaches only this route: the sealed vault and saving sealed items. Remove on the
// Security page cuts it within 30 s.
//   GET  ?since=<rev>[&after=<id>]   like GET /api/passwords, plus {owner, device}
//   POST {action: "put", items}      save items the extension sealed (a new login, a changed password, last used)
import { NextRequest, NextResponse } from "next/server";
import { allowedEmails } from "@/lib/auth/server";
import { changesSince, cleanPut, clientIp, deviceFor, getVault, logEvent, NotSetUp, putItems, Refused, type DeviceRow } from "@/lib/passwords/server";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";
export const maxDuration = 30;

const NO_STORE = { "Cache-Control": "no-store" };
const fail = (error: string, status = 400) => NextResponse.json({ error }, { status, headers: NO_STORE });
const ok = (data: unknown) => NextResponse.json(data, { headers: NO_STORE });
const MAX_BODY = 4 * 1024 * 1024;

async function device(req: NextRequest): Promise<{ dev: DeviceRow } | { res: NextResponse }> {
  const m = (req.headers.get("authorization") || "").match(/^Bearer\s+(\S{10,200})$/i);
  if (!m) return { res: fail("Connect this browser on the Security page of your Passwords app.", 401) };
  try {
    const dev = await deviceFor(m[1], clientIp(req));
    if (!dev) return { res: fail("This browser was removed from the vault. Connect it again on the Security page of your Passwords app.", 401) };
    if (!allowedEmails().includes(dev.owner)) return { res: fail("This vault's login has no access any more.", 403) };
    return { dev };
  } catch (err) {
    if (err instanceof NotSetUp) return { res: fail(err.message, 503) };
    return { res: fail("The vault can't be reached right now.", 503) };
  }
}

export async function GET(req: NextRequest) {
  const d = await device(req);
  if ("res" in d) return d.res;
  const p = req.nextUrl.searchParams;
  try {
    const vault = await getVault(d.dev.owner);
    if (!vault) return fail("The vault is gone.", 404);
    const since = Math.max(0, Number(p.get("since")) || 0);
    const { rows, more } = await changesSince(d.dev.owner, since, p.get("after"));
    if (since === 0 && !p.get("after")) await logEvent(d.dev.owner, `device:${d.dev.name}`, "read", `${rows.length} items`, clientIp(req));
    return ok({
      owner: d.dev.owner,
      device: { id: d.dev.id, name: d.dev.name },
      vault: { kdf: vault.kdf, wrapped_key: vault.wrapped_key, revision: vault.revision },
      items: rows,
      more,
    });
  } catch (err) {
    if (err instanceof Refused) return fail(err.message, err.status);
    console.error("Passwords device load failed:", err instanceof Error ? err.message : "unknown error");
    return fail("The vault could not be loaded. Try again.", 503);
  }
}

export async function POST(req: NextRequest) {
  const d = await device(req);
  if ("res" in d) return d.res;
  if (Number(req.headers.get("content-length")) > MAX_BODY) return fail("Too big at once.", 413);
  try {
    const text = await req.text();
    if (text.length > MAX_BODY) return fail("Too big at once.", 413);
    const body = JSON.parse(text) as Record<string, unknown>;
    if (body?.action !== "put") return fail("Unknown action.");
    const items = cleanPut(body.items);
    const revision = await putItems(d.dev.owner, items);
    await logEvent(d.dev.owner, `device:${d.dev.name}`, "saved", `${items.length} item${items.length === 1 ? "" : "s"}`, clientIp(req));
    return ok({ revision });
  } catch (err) {
    if (err instanceof SyntaxError) return fail("Not valid JSON.");
    if (err instanceof Refused) return fail(err.message, err.status);
    console.error("Passwords device save failed:", err instanceof Error ? err.message : "unknown error");
    return fail("Could not save. Try again.", 503);
  }
}
