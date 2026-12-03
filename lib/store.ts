// A tiny key -> JSON store on the Supabase table pm_kv (supabase/schema.sql), service key, server only. The 2FA tool keeps
// one row per account in it (`2fa:<id>`).

export interface DocStore {
  get(key: string): Promise<unknown | null>;
  put(key: string, value: unknown): Promise<void>;
  delete(key: string): Promise<void>;
  list(prefix: string): Promise<string[]>;
  entries(prefix: string): Promise<[string, unknown][]>;
}

class SupabaseStore implements DocStore {
  constructor(private url: string, private key: string) {}

  private async req(path: string, init: RequestInit = {}) {
    const res = await fetch(`${this.url}/rest/v1/${path}`, {
      ...init,
      headers: { apikey: this.key, Authorization: `Bearer ${this.key}`, "Content-Type": "application/json", ...(init.headers || {}) },
      cache: "no-store",
    });
    if (!res.ok) throw new Error(`Store ${init.method || "GET"} failed (HTTP ${res.status})`);
    return res;
  }
  async get(key: string) {
    const rows = (await (await this.req(`pm_kv?key=eq.${encodeURIComponent(key)}&select=value`)).json()) as { value: unknown }[];
    return rows[0]?.value ?? null;
  }
  async put(key: string, value: unknown) {
    await this.req("pm_kv", { method: "POST", headers: { Prefer: "resolution=merge-duplicates" }, body: JSON.stringify({ key, value, updated_at: new Date().toISOString() }) });
  }
  async delete(key: string) {
    await this.req(`pm_kv?key=eq.${encodeURIComponent(key)}`, { method: "DELETE" });
  }
  async list(prefix: string) {
    return (await this.entries(prefix)).map(([k]) => k);
  }
  async entries(prefix: string) {
    const like = encodeURIComponent(`${prefix.replace(/[%_]/g, (c) => `\\${c}`)}%`);
    const rows = (await (await this.req(`pm_kv?key=like.${like}&select=key,value&order=key&limit=1000`)).json()) as { key: string; value: unknown }[];
    return rows.map((r) => [r.key, r.value] as [string, unknown]);
  }
}

export class StoreMissing extends Error {}

export function getStore(): DocStore {
  const url = (process.env.SUPABASE_URL || process.env.NEXT_PUBLIC_SUPABASE_URL || "").replace(/\/+$/, "");
  const key = process.env.SUPABASE_SERVICE_ROLE_KEY || "";
  if (!url || !key) throw new StoreMissing("The database is not configured (NEXT_PUBLIC_SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY).");
  return new SupabaseStore(url, key);
}
