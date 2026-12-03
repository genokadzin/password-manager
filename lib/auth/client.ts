// Browser side of sign-in: a Supabase Auth session (email + password), kept in localStorage so you stay signed in,
// refreshed before it runs out, shared by every tab. api() = fetch for this site's /api routes with the session token.

export interface Session {
  access_token: string;
  refresh_token: string;
  expires_at: number; // seconds
  user: { id: string; email: string };
}

export class AuthError extends Error {
  constructor(message: string, public status = 0) {
    super(message);
  }
}

const KEY = "pm-session";

/** Next.js inlines NEXT_PUBLIC_* only when written out in full. Public by design (anon key; RLS guards the data). */
export function authConfig(): { url: string; key: string } | null {
  const url = (process.env.NEXT_PUBLIC_SUPABASE_URL || "").trim().replace(/\/+$/, "");
  const key = (process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY || "").trim();
  return url && key ? { url, key } : null;
}

let current: Session | null | undefined; // undefined = not read yet
let refreshing: Promise<Session | null> | null = null;
const listeners = new Set<(s: Session | null) => void>();

function read(): Session | null {
  try {
    const s = JSON.parse(localStorage.getItem(KEY) || "null");
    return s && typeof s.access_token === "string" && typeof s.refresh_token === "string" ? s : null;
  } catch {
    return null;
  }
}
function write(s: Session | null) {
  current = s;
  try {
    if (s) localStorage.setItem(KEY, JSON.stringify(s));
    else localStorage.removeItem(KEY);
  } catch {
    /* private mode: the sign-in lasts until the tab closes */
  }
  for (const fn of listeners) fn(s);
}
if (typeof window !== "undefined") {
  // another tab signed in, refreshed or signed out
  window.addEventListener("storage", (e) => {
    if (e.key !== KEY) return;
    current = read();
    for (const fn of listeners) fn(current);
  });
}

export function currentSession(): Session | null {
  if (current === undefined) current = typeof window === "undefined" ? null : read();
  return current;
}
export function onSession(fn: (s: Session | null) => void): () => void {
  listeners.add(fn);
  return () => listeners.delete(fn);
}

function toSession(raw: Record<string, unknown>): Session {
  const user = (raw.user ?? {}) as { id?: string; email?: string };
  const expiresAt = Number(raw.expires_at) || Math.floor(Date.now() / 1000) + (Number(raw.expires_in) || 3600);
  return { access_token: String(raw.access_token), refresh_token: String(raw.refresh_token), expires_at: expiresAt, user: { id: String(user.id || ""), email: String(user.email || "").toLowerCase() } };
}

async function gotrue(path: string, init: { method?: string; body?: unknown; token?: string } = {}): Promise<Record<string, unknown>> {
  const cfg = authConfig();
  if (!cfg) throw new AuthError("Sign-in is not configured on this site.");
  const headers: Record<string, string> = { apikey: cfg.key, "Content-Type": "application/json" };
  if (init.token) headers.Authorization = `Bearer ${init.token}`;
  let res: Response;
  try {
    res = await fetch(`${cfg.url}/auth/v1${path}`, { method: init.method || "POST", headers, body: init.body === undefined ? undefined : JSON.stringify(init.body) });
  } catch {
    throw new AuthError("Can't reach the sign-in server. Check the connection.");
  }
  const data = (await res.json().catch(() => ({}))) as Record<string, unknown>;
  if (!res.ok) throw new AuthError(String(data.msg || data.error_description || data.message || data.error || `Error ${res.status}`), res.status);
  return data;
}

export async function signIn(email: string, password: string): Promise<Session> {
  try {
    const s = toSession(await gotrue("/token?grant_type=password", { body: { email: email.trim().toLowerCase(), password } }));
    write(s);
    return s;
  } catch (e) {
    if (e instanceof AuthError && e.status === 400) throw new AuthError("Wrong email or password.", 400);
    throw e;
  }
}

/** A valid access token (refreshed when it has under a minute left), or null when signed out. */
export async function token({ force = false } = {}): Promise<string | null> {
  const s = currentSession();
  if (!s) return null;
  if (!force && s.expires_at * 1000 - Date.now() > 60_000) return s.access_token;
  if (!refreshing) {
    refreshing = (async () => {
      try {
        const fresh = toSession(await gotrue("/token?grant_type=refresh_token", { body: { refresh_token: s.refresh_token } }));
        write(fresh);
        return fresh;
      } catch (e) {
        if (!(e instanceof AuthError) || !e.status || e.status >= 500) throw e; // offline: keep the session, try later
        const other = read(); // another tab may have refreshed first (the old refresh token is then used up)
        if (other && other.refresh_token !== s.refresh_token) {
          current = other;
          return other;
        }
        write(null); // the session ended (signed out elsewhere, access removed): back to the sign-in screen
        return null;
      } finally {
        refreshing = null;
      }
    })();
  }
  return (await refreshing)?.access_token ?? null;
}

export async function signOut(): Promise<void> {
  const s = currentSession();
  write(null);
  if (s) await gotrue("/logout?scope=local", { token: s.access_token }).catch(() => {});
}

function withToken(init: RequestInit, t: string | null): RequestInit {
  const headers = new Headers(init.headers);
  if (t) headers.set("Authorization", `Bearer ${t}`);
  return { ...init, headers };
}

/** fetch() for this site's /api routes, signed in. A 401 gets one refresh + retry; a second 401 signs out. */
export async function api(input: string, init: RequestInit = {}): Promise<Response> {
  const t = await token().catch(() => currentSession()?.access_token ?? null);
  const res = await fetch(input, withToken(init, t));
  if (res.status !== 401 || !t) return res;
  const t2 = await token({ force: true }).catch(() => null);
  if (!t2) return res;
  const again = await fetch(input, withToken(init, t2));
  if (again.status === 401) write(null);
  return again;
}
