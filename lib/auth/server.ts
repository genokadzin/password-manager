// Server side of sign-in: checks the session token of a request against Supabase Auth (/auth/v1/user, which also refuses
// signed-out and banned users) and the ALLOWED_EMAILS list. Runs in the API routes; fetch only.

export interface Who {
  userId: string;
  email: string;
}

const CACHE_MS = 10_000;
const seen = new Map<string, Who & { until: number }>();

function bearer(req: Request): string | null {
  const m = (req.headers.get("authorization") || "").match(/^Bearer\s+([A-Za-z0-9._-]{20,4096})$/i);
  return m ? m[1] : null;
}

/** The emails that may use this app (ALLOWED_EMAILS, comma separated, lowercase). Empty = nobody. */
export function allowedEmails(raw = process.env.ALLOWED_EMAILS): string[] {
  return (raw || "")
    .split(/[,\s]+/)
    .map((e) => e.trim().toLowerCase())
    .filter(Boolean);
}

export type AuthResult = { who: Who } | { status: 401 | 403 | 503; error: string };

/** Who is calling, or why not. Nothing from the browser is trusted: Supabase checks the token itself. */
export async function authorize(req: Request): Promise<AuthResult> {
  const url = (process.env.NEXT_PUBLIC_SUPABASE_URL || "").trim().replace(/\/+$/, "");
  const anon = (process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY || "").trim();
  if (!url || !anon) return { status: 503, error: "Sign-in is not configured on this server (NEXT_PUBLIC_SUPABASE_URL / NEXT_PUBLIC_SUPABASE_ANON_KEY)." };
  const token = bearer(req);
  if (!token) return { status: 401, error: "Sign in first." };
  const hit = seen.get(token);
  let who: Who | null = hit && hit.until > Date.now() ? hit : null;
  if (!who) {
    let res: Response;
    try {
      res = await fetch(`${url}/auth/v1/user`, { headers: { apikey: anon, Authorization: `Bearer ${token}` }, cache: "no-store" });
    } catch {
      return { status: 503, error: "Sign-in can't be checked right now. Try again shortly." };
    }
    if (res.status >= 500) return { status: 503, error: "Sign-in can't be checked right now. Try again shortly." };
    if (!res.ok) return { status: 401, error: "Sign in first." };
    const u = (await res.json()) as { id?: string; email?: string };
    if (!u.id || !u.email) return { status: 401, error: "Sign in first." };
    who = { userId: u.id, email: u.email.toLowerCase() };
    if (seen.size > 500) seen.clear();
    seen.set(token, { ...who, until: Date.now() + CACHE_MS });
  }
  if (!allowedEmails().includes(who.email)) return { status: 403, error: "This account is not allowed here (ALLOWED_EMAILS)." };
  return { who };
}
