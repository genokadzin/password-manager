"use client";

// The password manager page: your vault (list + the open item), import from LastPass, the generator, and Security (the
// Chrome extension, connected browsers, Emergency Kit, master password, export, access log). Everything is sealed in
// this browser before it leaves (lib/passwords/crypto.ts); the server stores boxes it can't open.
import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent, type ReactNode } from "react";
import "./passwords.css";
import PageHead from "../shell/PageHead";
import { useAuth } from "../auth/AuthGate";
import { CheckIcon, CopyIcon, ExternalIcon, PlusIcon, SearchIcon, TrashIcon } from "../icons";
import { useDismiss } from "../useDismiss";
import { usePersisted } from "../usePersisted";
import * as V from "./vault";
import {
  byTitle, GEN_DEFAULT, generatePassword, hostOf, MATCH_LABEL, MATCH_MODES, matchesQuery, parseLastPass, parseUrl, reusedPasswords, strength, titleOf, toCsv,
  type GenOptions, type ImportResult, type Item, type MatchMode,
} from "@/lib/passwords/items";
import { newSecretKey, WrongPassword } from "@/lib/passwords/crypto";
import { CLIPBOARD_CLEAR_MS, PASSWORDS_EXTENSION_ID, PASSWORDS_EXTENSION_VERSION } from "@/lib/passwords/shared";
import { base32Decode, codesAt, parseKeyInput, spaced } from "@/lib/twofa";

type Section = "vault" | "security";

// ---------- small parts ----------

let clearTimer: ReturnType<typeof setTimeout> | null = null;
/** Copy, then wipe the clipboard after 30 s (the browser only allows it while this tab has focus). */
async function copySecret(text: string, secret: boolean): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text);
  } catch {
    return false;
  }
  if (secret) {
    if (clearTimer) clearTimeout(clearTimer);
    clearTimer = setTimeout(async () => {
      try {
        if ((await navigator.clipboard.readText()) === text) await navigator.clipboard.writeText("");
      } catch {
        /* the browser won't let us look: leave the clipboard alone rather than wipe something else */
      }
    }, CLIPBOARD_CLEAR_MS);
  }
  return true;
}

function UserIcon() {
  return (
    <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" aria-hidden>
      <circle cx="12" cy="8" r="4" />
      <path d="M4 21v-1a8 8 0 0 1 16 0v1" />
    </svg>
  );
}
function KeyIcon() {
  return (
    <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="square" aria-hidden>
      <circle cx="8" cy="15" r="4.5" />
      <path d="M11.2 11.8L20 3M16.5 6.5l2.5 2.5M14 9l2 2" />
    </svg>
  );
}

function CopyButton({ value, label, secret = false, small = false, icon }: { value: string; label: string; secret?: boolean; small?: boolean; icon?: "user" | "key" }) {
  const [done, setDone] = useState(false);
  const copy = async (e: React.MouseEvent) => {
    e.stopPropagation();
    if (!value || !(await copySecret(value, secret))) return;
    setDone(true);
    setTimeout(() => setDone(false), 1500);
  };
  return (
    <button type="button" className={small ? "icon-btn pw-copy-sm" : "btn pw-copy"} onClick={copy} aria-label={`Copy ${label}`} title={`Copy ${label}`} disabled={!value}>
      {done ? <CheckIcon size={14} /> : icon === "user" ? <UserIcon /> : icon === "key" ? <KeyIcon /> : <CopyIcon size={14} />}
      {!small && <span>{done ? "Copied" : "Copy"}</span>}
    </button>
  );
}

function Tile({ item }: { item: Item }) {
  const t = titleOf(item).replace(/^https?:\/\//, "");
  return (
    <span className="pw-tile" aria-hidden data-note={item.type === "note" || undefined}>
      {item.type === "note" ? "¶" : (t.trim()[0] || "?").toUpperCase()}
    </span>
  );
}

function EyeIcon({ open }: { open: boolean }) {
  return (
    <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" aria-hidden>
      <path d="M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12z" />
      {open ? <circle cx="12" cy="12" r="3" /> : <path d="M4 4l16 16" />}
    </svg>
  );
}

function StarIcon({ on }: { on: boolean }) {
  return (
    <svg width="14" height="14" viewBox="0 0 24 24" fill={on ? "currentColor" : "none"} stroke="currentColor" strokeWidth="1.8" aria-hidden>
      <path d="M12 3l2.8 5.9 6.2.8-4.6 4.3 1.2 6.2L12 17.1 6.4 20.2l1.2-6.2L3 9.7l6.2-.8z" />
    </svg>
  );
}

/** The live one-time code of an item's key. */
function Totp({ secret }: { secret: string }) {
  const parsed = useMemo(() => parseKeyInput(secret), [secret]);
  const [code, setCode] = useState<{ code: string; left: number } | null>(null);
  useEffect(() => {
    if ("error" in parsed) return;
    let alive = true;
    const tick = async () => {
      const now = Date.now();
      const c = await codesAt(base32Decode(parsed.key), parsed, now);
      if (alive) setCode({ code: c.code, left: Math.max(0, Math.ceil((c.until - now) / 1000)) });
    };
    tick();
    const t = setInterval(tick, 1000);
    return () => {
      alive = false;
      clearInterval(t);
    };
  }, [parsed]);
  if ("error" in parsed) return <span className="pw-muted">{parsed.error}</span>;
  if (!code) return <span className="pw-muted">…</span>;
  return (
    <>
      <span className="pw-mono pw-value" data-ending={code.left <= 5 || undefined}>
        {spaced(code.code)}
      </span>
      <span className="pw-muted tnum">{code.left}s</span>
      <CopyButton value={code.code} label="the one-time code" />
    </>
  );
}

function Field({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="pw-field">
      <div className="pw-label">{label}</div>
      <div className="pw-field-body">{children}</div>
    </div>
  );
}

function when(ms: number | string | null | undefined): string {
  if (!ms) return "never";
  const d = new Date(ms);
  if (Number.isNaN(d.getTime())) return "never";
  const days = (Date.now() - d.getTime()) / 86400000;
  if (days < 1 / 24) return `${Math.max(1, Math.round(days * 1440))} min ago`;
  if (days < 1) return `${Math.round(days * 24)} h ago`;
  return d.toLocaleDateString("en", { month: "short", day: "numeric", ...(days > 300 ? { year: "numeric" } : {}) });
}

function download(name: string, text: string, type: string) {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 2000);
}

// ---------- the lock screens ----------

function Center({ title, children }: { title: string; children: ReactNode }) {
  return (
    <div className="pw-center">
      <div className="card pw-gate">
        <h1 className="pw-gate-title">{title}</h1>
        {children}
      </div>
    </div>
  );
}

function PasswordInput({ value, onChange, label, autoFocus, autoComplete, invalid }: { value: string; onChange: (v: string) => void; label: string; autoFocus?: boolean; autoComplete: string; invalid?: boolean }) {
  const [show, setShow] = useState(false);
  return (
    <label className="field">
      {label}
      <span className="pw-input-row">
        <input
          className="input pw-mono"
          type={show ? "text" : "password"}
          value={value}
          onChange={(e) => onChange(e.target.value)}
          autoFocus={autoFocus}
          autoComplete={autoComplete}
          spellCheck={false}
          autoCapitalize="off"
          autoCorrect="off"
          aria-invalid={invalid || undefined}
          data-pw-ignore
        />
        <button type="button" className="icon-btn" onClick={() => setShow((s) => !s)} aria-label={show ? "Hide" : "Show"} title={show ? "Hide" : "Show"}>
          <EyeIcon open={!show} />
        </button>
      </span>
    </label>
  );
}

function kitHtml(email: string, secretKey: string): string {
  const esc = (s: string) => s.replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" })[c]!);
  return `<!doctype html><html><head><meta charset="utf-8"><title>Passwords - Emergency Kit</title>
<style>body{font:15px -apple-system,system-ui,sans-serif;max-width:640px;margin:48px auto;color:#111;padding:0 24px}h1{font-size:24px}
.box{border:1px solid #999;border-radius:6px;padding:16px;margin:16px 0}.k{font:600 20px ui-monospace,Menlo,monospace;letter-spacing:1px}
.blank{border-bottom:1px solid #999;height:32px}small{color:#555}</style></head><body>
<h1>Passwords - Emergency Kit</h1>
<p>Created ${esc(new Date().toLocaleDateString("en", { year: "numeric", month: "long", day: "numeric" }))}. Print it or keep it somewhere safe and offline.</p>
<div class="box"><small>Sign-in</small><div>${esc(email)}</div><div>${esc(location.origin)}</div></div>
<div class="box"><small>Secret Key</small><div class="k">${esc(secretKey)}</div></div>
<div class="box"><small>Master password (write it by hand, or leave it empty and remember it)</small><div class="blank"></div></div>
<p><small>The vault opens only with BOTH the master password and this Secret Key. Nobody can reset them, not even whoever runs the server.
A new browser or phone asks for the Secret Key once.</small></p></body></html>`;
}

function CreateVault({ email }: { email: string }) {
  const [step, setStep] = useState<"password" | "kit">("password");
  const [pw, setPw] = useState("");
  const [again, setAgain] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [saved, setSaved] = useState(false);
  const sk = useMemo(() => newSecretKey(), []);
  const s = strength(pw);
  const done = useRef(false);

  const next = (e: FormEvent) => {
    e.preventDefault();
    if (pw.length < 10) return setError("Use at least 10 characters (a short sentence works well).");
    if (s.label === "Weak") return setError("This password is too easy to guess. Make it longer.");
    if (pw !== again) return setError("The two passwords are different.");
    setError("");
    setStep("kit");
  };
  const finish = async () => {
    if (done.current) return;
    setBusy(true);
    setError("");
    try {
      done.current = true;
      await V.create(pw, sk);
    } catch (e) {
      done.current = false;
      setError(e instanceof Error ? e.message : "The vault could not be made.");
    } finally {
      setBusy(false);
    }
  };

  if (step === "kit")
    return (
      <Center title="Your Secret Key">
        <p className="pw-text">The vault opens only with your master password AND this key. Save the Emergency Kit: a new browser or phone asks for the key once, and nobody can recover it for you.</p>
        <div className="pw-sk pw-mono" aria-label="Secret Key">
          {sk}
        </div>
        <div className="pw-acts">
          <button type="button" className="btn" onClick={() => download("Passwords - Emergency Kit.html", kitHtml(email, sk), "text/html")}>
            Download Emergency Kit
          </button>
          <CopyButton value={sk} label="the Secret Key" />
        </div>
        <label className="check-label pw-check">
          <input type="checkbox" checked={saved} onChange={(e) => setSaved(e.target.checked)} /> I saved the Secret Key
        </label>
        {error && <div className="pw-error">{error}</div>}
        <div className="pw-acts">
          <button type="button" className="btn btn-primary" disabled={!saved || busy} onClick={finish}>
            {busy ? "Making the vault…" : "Open the vault"}
          </button>
          <button type="button" className="btn" disabled={busy} onClick={() => setStep("password")}>
            Back
          </button>
        </div>
      </Center>
    );

  return (
    <Center title="Make your vault">
      <form onSubmit={next} className="pw-form" autoComplete="off">
        <p className="pw-text">Pick a master password. It never leaves this browser and can&apos;t be reset, so make it long and memorable.</p>
        <PasswordInput label="Master password" value={pw} onChange={setPw} autoFocus autoComplete="new-password" invalid={!!error} />
        {pw && <div className="pw-strength" data-level={s.label}>{s.label}</div>}
        <PasswordInput label="Type it again" value={again} onChange={setAgain} autoComplete="new-password" invalid={!!error && pw !== again} />
        {error && <div className="pw-error">{error}</div>}
        <div className="pw-acts">
          <button className="btn btn-primary" type="submit">
            Next
          </button>
        </div>
      </form>
    </Center>
  );
}

function Unlock({ email }: { email: string }) {
  const hasKey = !!V.localSecretKey(email);
  const [pw, setPw] = useState("");
  const [sk, setSk] = useState("");
  const [askKey, setAskKey] = useState(!hasKey);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const fails = useRef(0);
  const [waitUntil, setWaitUntil] = useState(0);
  const [, tick] = useState(0);
  useEffect(() => {
    if (!waitUntil) return;
    const t = setInterval(() => (Date.now() >= waitUntil ? (setWaitUntil(0), clearInterval(t)) : tick((x) => x + 1)), 500);
    return () => clearInterval(t);
  }, [waitUntil]);
  const waiting = waitUntil > Date.now();

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!pw || busy || waiting) return;
    setBusy(true);
    setError("");
    try {
      await V.unlock(pw, askKey ? sk : undefined);
    } catch (err) {
      if (err instanceof WrongPassword) {
        fails.current++;
        setError(askKey ? "Wrong master password or Secret Key." : "Wrong master password.");
        if (fails.current >= 5) setWaitUntil(Date.now() + 30_000);
        setPw("");
      } else setError(err instanceof Error ? err.message : "Could not unlock.");
    } finally {
      setBusy(false);
    }
  };
  return (
    <Center title="Passwords are locked">
      <form onSubmit={submit} className="pw-form">
        {/* the browser's own password manager must not offer to save the master password into itself */}
        <input type="text" name="username" autoComplete="username" value={email} readOnly hidden />
        <PasswordInput label="Master password" value={pw} onChange={setPw} autoFocus autoComplete="current-password" invalid={!!error} />
        {askKey ? (
          <label className="field">
            Secret Key
            <input className="input pw-mono" value={sk} onChange={(e) => setSk(e.target.value)} placeholder="PW1-XXXXX-XXXXX-XXXXX-XXXXX-XXXXX" spellCheck={false} autoCapitalize="characters" autoCorrect="off" data-pw-ignore />
          </label>
        ) : null}
        {error && <div className="pw-error" role="alert">{error}</div>}
        <div className="pw-acts">
          <button className="btn btn-primary" type="submit" disabled={busy || waiting || !pw}>
            {busy ? "Unlocking…" : waiting ? `Wait ${Math.ceil((waitUntil - Date.now()) / 1000)} s` : "Unlock"}
          </button>
          {hasKey && (
            <button type="button" className="btn btn-ghost" onClick={() => setAskKey((a) => !a)}>
              {askKey ? "Use the saved Secret Key" : "Use another Secret Key"}
            </button>
          )}
        </div>
      </form>
    </Center>
  );
}

// ---------- the vault ----------

type Filter = "all" | "logins" | "notes" | "favourites" | "weak" | "reused" | "totp";
const FILTERS: [Filter, string][] = [
  ["all", "All items"],
  ["logins", "Logins"],
  ["notes", "Notes"],
  ["favourites", "Favourites"],
  ["totp", "With one-time codes"],
  ["weak", "Weak passwords"],
  ["reused", "Reused passwords"],
];
type Sort = "name" | "used" | "changed";
const SORTS: [Sort, string][] = [
  ["name", "Name"],
  ["used", "Last used"],
  ["changed", "Last changed"],
];
const PAGE = 200;

function VaultView({ openId }: { openId?: string }) {
  const v = V.useVault();
  const [query, setQuery] = useState("");
  const [filter, setFilter] = usePersisted<Filter>("pw:filter", "all", (x) => FILTERS.some(([f]) => f === x));
  const [folder, setFolder] = usePersisted<string>("pw:folder", "", (x) => typeof x === "string");
  const [sort, setSort] = usePersisted<Sort>("pw:sort", "name", (x) => SORTS.some(([s]) => s === x));
  const [limit, setLimit] = useState(PAGE);
  const [editing, setEditing] = useState<{ id: string | null } | null>(null);
  const [importing, setImporting] = useState(false);
  const [connecting, setConnecting] = useState(false);
  const [deleting, setDeleting] = useState<V.Entry | null>(null);
  const { access } = useAuth();
  const search = useRef<HTMLInputElement>(null);

  const entries = v.entries;
  const reused = useMemo(() => reusedPasswords(entries.map((e) => e.item)), [entries]);
  const folders = useMemo(() => [...new Set(entries.map((e) => e.item.folder).filter(Boolean))].sort((a, b) => a.localeCompare(b)), [entries]);
  const activeFolder = folders.includes(folder) ? folder : "";
  const list = useMemo(() => {
    const q = query.trim();
    const out = entries.filter(({ item }) => {
      if (activeFolder && item.folder !== activeFolder) return false;
      if (filter === "logins" && item.type !== "login") return false;
      if (filter === "notes" && item.type !== "note") return false;
      if (filter === "favourites" && !item.fav) return false;
      if (filter === "totp" && !item.totp) return false;
      if (filter === "weak" && (item.type !== "login" || !item.password || strength(item.password).label !== "Weak")) return false;
      if (filter === "reused" && !reused.has(item.password)) return false;
      return matchesQuery(item, q);
    });
    if (sort === "used") out.sort((a, b) => b.item.lastUsed - a.item.lastUsed || byTitle(a.item, b.item));
    else if (sort === "changed") out.sort((a, b) => b.item.updated - a.item.updated || byTitle(a.item, b.item));
    else out.sort((a, b) => Number(b.item.fav) - Number(a.item.fav) || byTitle(a.item, b.item));
    return out;
  }, [entries, query, activeFolder, filter, sort, reused]);

  useEffect(() => setLimit(PAGE), [query, folder, filter, sort]);
  // "/" or Cmd+K = search; keeps working in the list
  useEffect(() => {
    const k = (e: KeyboardEvent) => {
      if (document.querySelector(".modal-backdrop")) return;
      const typing = e.target instanceof HTMLElement && /INPUT|TEXTAREA|SELECT/.test(e.target.tagName);
      if ((e.key === "/" && !typing) || ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k")) {
        e.preventDefault();
        search.current?.focus();
      }
    };
    window.addEventListener("keydown", k);
    return () => window.removeEventListener("keydown", k);
  }, []);
  // pull what the extension saved, every minute while open, and when coming back to the tab
  useEffect(() => {
    const t = setInterval(() => document.visibilityState === "visible" && V.sync(), 60_000);
    const back = () => document.visibilityState === "visible" && V.sync();
    document.addEventListener("visibilitychange", back);
    return () => {
      clearInterval(t);
      document.removeEventListener("visibilitychange", back);
    };
  }, []);

  const open = openId ? entries.find((e) => e.id === openId) : undefined;
  const go = (id?: string) => {
    window.location.hash = id ? `#passwords/${id}` : "#passwords";
  };

  const head = (
    <PageHead
      title="Passwords"
      actions={
        <>
          <button className="btn" onClick={() => setImporting(true)}>
            Import
          </button>
          <button className="btn" onClick={() => setConnecting(true)}>
            Connect
          </button>
          <button className="btn" onClick={() => V.lock()} title="Lock the vault on this page">
            Lock
          </button>
          <button className="btn btn-primary" onClick={() => setEditing({ id: null })}>
            <PlusIcon size={14} /> Add
          </button>
        </>
      }
    />
  );

  return (
    <div className="pw pw-vault" data-open={openId ? "" : undefined} data-empty={entries.length === 0 || undefined}>
      {head}
      {v.syncError && <div className="notice notice-warn pw-notice">Sync: {v.syncError}</div>}
      {v.broken.length > 0 && (
        <div className="notice notice-warn pw-notice">{v.broken.length} saved item{v.broken.length === 1 ? "" : "s"} could not be opened with this vault key. Nothing was deleted; they stay on the server.</div>
      )}
      <div className="filters pw-filters">
        <label className="search pw-search">
          <SearchIcon />
          <input ref={search} aria-label="Search passwords" placeholder="Search…" value={query} onChange={(e) => setQuery(e.target.value)} data-pw-ignore />
        </label>
        <select className="select" value={filter} onChange={(e) => setFilter(e.target.value as Filter)} aria-label="Show">
          {FILTERS.map(([f, label]) => (
            <option key={f} value={f}>
              {label}
            </option>
          ))}
        </select>
        {folders.length > 0 && (
          <select className="select" value={activeFolder} onChange={(e) => setFolder(e.target.value)} aria-label="Folder">
            <option value="">All folders</option>
            {folders.map((f) => (
              <option key={f} value={f}>
                {f}
              </option>
            ))}
          </select>
        )}
        <select className="select" value={sort} onChange={(e) => setSort(e.target.value as Sort)} aria-label="Sort">
          {SORTS.map(([s, label]) => (
            <option key={s} value={s}>
              {label}
            </option>
          ))}
        </select>
      </div>

      {entries.length === 0 ? (
        <div className="card empty pw-empty">
          <div className="empty-title">The vault is empty</div>
          <div>Import your LastPass export, or add the first login.</div>
          <div className="pw-acts pw-acts-center">
            <button className="btn btn-primary" onClick={() => setImporting(true)}>
              Import from LastPass
            </button>
            <button className="btn" onClick={() => setEditing({ id: null })}>
              Add a login
            </button>
          </div>
        </div>
      ) : (
        <div className="pw-split">
          <ul className="card pw-list" aria-label="Saved items">
            {list.length === 0 && <li className="empty">Nothing matches.</li>}
            {list.slice(0, limit).map(({ id, item }) => (
              <li key={id} className="pw-li">
                <a href={`#passwords/${id}`} className="pw-row" aria-current={id === openId ? "true" : undefined}>
                  <Tile item={item} />
                  <span className="pw-row-names">
                    <span className="pw-row-title">
                      {titleOf(item)}
                      {item.fav && (
                        <span className="pw-fav" aria-label="Favourite">
                          <StarIcon on />
                        </span>
                      )}
                    </span>
                    <span className="pw-row-sub">{item.type === "note" ? item.folder || "Note" : item.username || hostOf(item.urls[0] || "")}</span>
                  </span>
                </a>
                <span className="pw-row-acts">
                  {item.type === "login" && (
                    <>
                      <CopyButton small value={item.username} label="the username" icon="user" />
                      <CopyButton small value={item.password} label="the password" secret icon="key" />
                    </>
                  )}
                  <button type="button" className="icon-btn pw-copy-sm" onClick={() => setDeleting({ id, item, revision: 0 })} aria-label={`Delete ${titleOf(item)}`} title="Delete">
                    <TrashIcon size={14} />
                  </button>
                </span>
              </li>
            ))}
            {list.length > limit && (
              <li className="pw-more">
                <button className="btn" onClick={() => setLimit((l) => l + 1000)}>
                  Show {Math.min(1000, list.length - limit)} more
                </button>
              </li>
            )}
          </ul>
          <div className="pw-detail-col">
            {open ? (
              <Detail key={open.id} entry={open} reusedCount={reused.get(open.item.password) || 0} onEdit={() => setEditing({ id: open.id })} onDelete={() => setDeleting(open)} onClose={() => go()} />
            ) : openId && v.phase === "unlocked" ? (
              <Missing id={openId} onClose={() => go()} />
            ) : (
              <div className="card empty pw-pick">Pick an item on the left. Press / to search.</div>
            )}
          </div>
        </div>
      )}

      {editing && <Editor id={editing.id} folders={folders} onClose={() => setEditing(null)} onSaved={(id) => (setEditing(null), go(id))} onDeleted={() => (setEditing(null), go())} />}
      {importing && <ImportDialog onClose={() => setImporting(false)} />}
      {connecting && <ConnectDialog email={access.email} onClose={() => setConnecting(false)} />}
      {deleting && (
        <DeleteDialog
          entry={deleting}
          onClose={() => setDeleting(null)}
          onDeleted={() => {
            if (openId === deleting.id) go();
            setDeleting(null);
          }}
        />
      )}
    </div>
  );
}

/** An address of an item that is not in the vault (deleted, or from another vault): its earlier versions, to restore. */
function Missing({ id, onClose }: { id: string; onClose: () => void }) {
  const [versions, setVersions] = useState<Awaited<ReturnType<typeof V.versions>> | null>(null);
  const [error, setError] = useState("");
  useEffect(() => {
    V.versions(id).then(setVersions, (e) => setError(e instanceof Error ? e.message : "Could not load."));
  }, [id]);
  const restorable = (versions || []).filter((x) => x.item);
  return (
    <div className="card pw-detail">
      <div className="pw-detail-head">
        <button type="button" className="btn page-back pw-back" onClick={onClose}>
          ‹ All passwords
        </button>
        <div className="pw-detail-title">
          <h2>Not in the vault</h2>
        </div>
      </div>
      <div className="pw-sub">
        {error ? (
          <div className="pw-error">{error}</div>
        ) : !versions ? (
          <span className="pw-muted">Looking for earlier versions…</span>
        ) : !restorable.length ? (
          <span className="pw-muted">This item was deleted and has no version to bring back.</span>
        ) : (
          <ul className="pw-history">
            {restorable.map((x, i) => (
              <li key={i}>
                <span className="pw-muted">{new Date(x.savedAt).toLocaleString("en", { month: "short", day: "numeric", hour: "numeric", minute: "2-digit" })}</span>
                <span className="pw-break">
                  {titleOf(x.item!)} · {x.item!.username}
                </span>
                <button className="btn btn-sm" onClick={() => V.restore(id, { ...x.item!, updated: Date.now() }).catch((e) => setError(e instanceof Error ? e.message : "Could not restore."))}>
                  Restore
                </button>
              </li>
            ))}
          </ul>
        )}
      </div>
    </div>
  );
}

function Detail({ entry, reusedCount, onEdit, onDelete, onClose }: { entry: V.Entry; reusedCount: number; onEdit: () => void; onDelete: () => void; onClose: () => void }) {
  const { item, id } = entry;
  const [show, setShow] = useState(false);
  const [history, setHistory] = useState(false);
  const [versions, setVersions] = useState<Awaited<ReturnType<typeof V.versions>> | null>(null);
  const [versionsError, setVersionsError] = useState("");
  const s = item.password ? strength(item.password) : null;
  const toggleFav = () => V.saveItem(id, { fav: !item.fav }, { quiet: true }).catch((e) => setVersionsError(e instanceof Error ? e.message : "Could not save."));
  const loadVersions = async () => {
    setVersionsError("");
    try {
      setVersions(await V.versions(id));
    } catch (e) {
      setVersionsError(e instanceof Error ? e.message : "Could not load.");
    }
  };
  return (
    <div className="card pw-detail">
      <div className="pw-detail-head">
        <button type="button" className="btn page-back pw-back" onClick={onClose}>
          ‹ All passwords
        </button>
        <div className="pw-detail-title">
          <Tile item={item} />
          <h2>{titleOf(item)}</h2>
          <button type="button" className="icon-btn" onClick={toggleFav} aria-pressed={item.fav} aria-label={item.fav ? "Remove from favourites" : "Add to favourites"} title={item.fav ? "Remove from favourites" : "Add to favourites"}>
            <StarIcon on={item.fav} />
          </button>
        </div>
        <span className="pw-acts">
          <button className="btn" onClick={onDelete}>
            <TrashIcon size={14} /> Delete
          </button>
          <button className="btn" onClick={onEdit}>
            Edit
          </button>
        </span>
      </div>
      {item.type === "login" && (
        <>
          <Field label="Username">
            <span className="pw-value pw-break">{item.username || <span className="pw-muted">none</span>}</span>
            {item.username && <CopyButton value={item.username} label="the username" />}
          </Field>
          <Field label="Password">
            <span className="pw-value pw-mono pw-break">{item.password ? (show ? item.password : "••••••••••••") : <span className="pw-muted">none</span>}</span>
            {item.password && (
              <>
                <button type="button" className="icon-btn" onClick={() => setShow((x) => !x)} aria-label={show ? "Hide the password" : "Show the password"} title={show ? "Hide" : "Show"}>
                  <EyeIcon open={!show} />
                </button>
                <CopyButton value={item.password} label="the password" secret />
              </>
            )}
          </Field>
          {s && (s.label === "Weak" || reusedCount > 1) && (
            <div className="pw-warn">
              {s.label === "Weak" ? "Weak password. " : ""}
              {reusedCount > 1 ? `Used on ${reusedCount} logins.` : ""}
            </div>
          )}
          {item.totp && (
            <Field label="One-time code">
              <Totp secret={item.totp} />
            </Field>
          )}
          {item.urls.length > 0 && (
            <Field label={item.urls.length > 1 ? "Websites" : "Website"}>
              <span className="pw-urls">
                {item.urls.map((u, i) => {
                  const url = parseUrl(u);
                  return url ? (
                    <a key={`${i}-${u}`} className="pw-link" href={url.href} target="_blank" rel="noopener noreferrer">
                      {url.host}
                      <ExternalIcon />
                    </a>
                  ) : (
                    <span key={`${i}-${u}`} className="pw-break">
                      {u}
                    </span>
                  );
                })}
              </span>
            </Field>
          )}
        </>
      )}
      {item.notes && (
        <Field label="Notes">
          <div className="pw-notes">{item.notes}</div>
          {item.type === "note" && <CopyButton value={item.notes} label="the note" secret />}
        </Field>
      )}
      <Field label="Details">
        <span className="pw-muted">
          {[item.folder && `Folder ${item.folder}`, item.type === "login" && item.match !== "domain" && MATCH_LABEL[item.match], `Changed ${when(item.updated)}`, item.type === "login" && `Last filled ${when(item.lastUsed)}`].filter(Boolean).join(" · ")}
        </span>
      </Field>
      {item.history.length > 0 && (
        <div className="pw-sub">
          <button type="button" className="link-btn" onClick={() => setHistory((h) => !h)} aria-expanded={history}>
            {history ? "Hide earlier passwords" : `${item.history.length} earlier password${item.history.length === 1 ? "" : "s"}`}
          </button>
          {history && (
            <ul className="pw-history">
              {item.history.map((h, i) => (
                <li key={i}>
                  <span className="pw-mono pw-break">{h.password}</span>
                  <span className="pw-muted">until {when(h.until)}</span>
                  <CopyButton small value={h.password} label="this earlier password" secret />
                </li>
              ))}
            </ul>
          )}
        </div>
      )}
      <div className="pw-sub">
        {versions === null ? (
          <button type="button" className="link-btn" onClick={loadVersions}>
            Earlier versions
          </button>
        ) : versions.length === 0 ? (
          <span className="pw-muted">No earlier versions.</span>
        ) : (
          <ul className="pw-history">
            {versions.map((x, i) => (
              <li key={i}>
                <span className="pw-muted">{new Date(x.savedAt).toLocaleString("en", { month: "short", day: "numeric", hour: "numeric", minute: "2-digit" })}</span>
                <span className="pw-break">{x.item ? `${titleOf(x.item)} · ${x.item.username}` : x.deleted ? "deleted" : "can't be opened"}</span>
                {x.item && (
                  <button className="btn btn-sm" onClick={() => x.item && V.restore(id, { ...x.item, updated: Date.now() }).then(() => setVersions(null), (e) => setVersionsError(e instanceof Error ? e.message : "Could not restore."))}>
                    Restore
                  </button>
                )}
              </li>
            ))}
          </ul>
        )}
        {versionsError && <div className="pw-error">{versionsError}</div>}
      </div>
    </div>
  );
}

function Generator({ onUse, onClose }: { onUse: (pw: string) => void; onClose: () => void }) {
  const [opts, setOpts] = usePersisted<GenOptions>("pw:gen", GEN_DEFAULT, (x) => !!x && typeof (x as GenOptions).length === "number");
  const [pw, setPw] = useState(() => generatePassword(opts));
  const ref = useRef<HTMLDivElement>(null);
  // the saved options arrive after the first render (usePersisted): the shown password follows them
  useEffect(() => setPw(generatePassword(opts)), [opts.length, opts.digits, opts.symbols]); // eslint-disable-line react-hooks/exhaustive-deps
  useDismiss(ref, true, onClose);
  const change = (o: Partial<GenOptions>) => {
    const next = { ...opts, ...o };
    setOpts(next);
    setPw(generatePassword(next));
  };
  return (
    <div className="card pw-gen" ref={ref} role="dialog" aria-label="Password generator" onKeyDown={(e) => e.key === "Enter" && e.preventDefault()}>
      <div className="pw-mono pw-gen-out pw-break">{pw}</div>
      <label className="pw-gen-row">
        Length {opts.length}
        <input type="range" min={8} max={64} value={opts.length} onChange={(e) => change({ length: Number(e.target.value) })} />
      </label>
      <label className="check-label">
        <input type="checkbox" checked={opts.digits} onChange={(e) => change({ digits: e.target.checked })} /> Digits
      </label>
      <label className="check-label">
        <input type="checkbox" checked={opts.symbols} onChange={(e) => change({ symbols: e.target.checked })} /> Symbols
      </label>
      <div className="pw-acts">
        <button type="button" className="btn btn-primary" onClick={() => onUse(pw)}>
          Use it
        </button>
        <button type="button" className="btn" onClick={() => setPw(generatePassword(opts))}>
          Another
        </button>
      </div>
    </div>
  );
}

function Editor({ id, folders, onClose, onSaved, onDeleted }: { id: string | null; folders: string[]; onClose: () => void; onSaved: (id: string) => void; onDeleted: () => void }) {
  const prev = id ? V.vaultState().entries.find((e) => e.id === id)?.item : undefined;
  const [type, setType] = useState<Item["type"]>(prev?.type ?? "login");
  const [name, setName] = useState(prev?.name ?? "");
  const [urls, setUrls] = useState((prev?.urls ?? []).join("\n"));
  const [username, setUsername] = useState(prev?.username ?? "");
  const [password, setPassword] = useState(prev?.password ?? "");
  const [totp, setTotp] = useState(prev?.totp ?? "");
  const [notes, setNotes] = useState(prev?.notes ?? "");
  const [folder, setFolder] = useState(prev?.folder ?? "");
  const [match, setMatch] = useState<MatchMode>(prev?.match ?? "domain");
  const [show, setShow] = useState(!prev);
  const [gen, setGen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [confirmDelete, setConfirmDelete] = useState(0);
  const base = useRef(prev?.updated);
  const initial = useRef("");
  const snapshot = JSON.stringify([type, name, urls, username, password, totp, notes, folder, match]);
  if (!initial.current) initial.current = snapshot;
  const dirty = snapshot !== initial.current;
  const leave = useCallback(() => {
    if (!dirty || window.confirm("Discard your changes?")) onClose();
  }, [dirty, onClose]);
  useEffect(() => {
    const k = (e: KeyboardEvent) => e.key === "Escape" && leave();
    window.addEventListener("keydown", k);
    return () => window.removeEventListener("keydown", k);
  }, [leave]);
  const totpError = totp.trim() && "error" in parseKeyInput(totp) ? (parseKeyInput(totp) as { error: string }).error : "";
  const s = password ? strength(password) : null;

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (busy) return;
    const list = urls.split(/\n+/).map((u) => u.trim()).filter(Boolean);
    if (!name.trim() && !list.length && !username && type === "login") return setError("Give it a name or a website.");
    if (type === "note" && !name.trim()) return setError("Give the note a name.");
    if (totpError) return setError(`One-time code key: ${totpError}`);
    setBusy(true);
    setError("");
    try {
      const saved = await V.saveItem(id, { type, name, urls: type === "login" ? list : [], username: type === "login" ? username : "", password: type === "login" ? password : "", totp: type === "login" ? totp : "", notes, folder, match }, { base: base.current });
      onSaved(saved);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not save.");
      setBusy(false);
    }
  };
  const remove = async () => {
    if (!id) return;
    if (!confirmDelete) return setConfirmDelete(Date.now());
    if (Date.now() - confirmDelete < 600) return; // a double click is not a confirm
    setBusy(true);
    try {
      await V.deleteItems([id]);
      onDeleted();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not delete.");
      setBusy(false);
    }
  };
  const title = prev ? `Edit ${titleOf(prev)}` : type === "note" ? "New note" : "New login";

  return (
    <div className="modal-backdrop" onPointerDown={(e) => e.target === e.currentTarget && leave()} role="dialog" aria-modal="true" aria-label={title}>
      <div className="card modal-sheet pw-dialog">
        <div className="modal-head">
          <div className="modal-title">{title}</div>
          <button className="icon-btn" onClick={leave} aria-label="Close" title="Close">
            ×
          </button>
        </div>
        <form className="pw-form" onSubmit={submit} autoComplete="off">
          {!prev && (
            <div className="seg" role="radiogroup" aria-label="Kind">
              {(["login", "note"] as const).map((t) => (
                <button key={t} type="button" role="radio" aria-checked={type === t} data-active={type === t ? "true" : undefined} onClick={() => setType(t)}>
                  {t === "login" ? "Login" : "Note"}
                </button>
              ))}
            </div>
          )}
          <label className="field">
            Name
            <input className="input" value={name} onChange={(e) => setName(e.target.value)} maxLength={200} placeholder={type === "login" ? "Google - work" : "Wi-Fi at home"} autoFocus data-pw-ignore />
          </label>
          {type === "login" && (
            <>
              <label className="field">
                Website
                <textarea className="input pw-urls-input" value={urls} onChange={(e) => setUrls(e.target.value)} rows={Math.min(4, Math.max(1, urls.split("\n").length))} placeholder="accounts.google.com (one per line)" spellCheck={false} data-pw-ignore />
              </label>
              <label className="field">
                Username
                <input className="input" value={username} onChange={(e) => setUsername(e.target.value)} maxLength={500} spellCheck={false} autoCapitalize="off" autoCorrect="off" data-pw-ignore />
              </label>
              <div className="field pw-pass-field">
                <span>Password</span>
                <span className="pw-input-row">
                  <input className="input pw-mono" type={show ? "text" : "password"} value={password} onChange={(e) => setPassword(e.target.value)} maxLength={1000} spellCheck={false} autoCapitalize="off" autoCorrect="off" autoComplete="off" aria-label="Password" data-pw-ignore />
                  <button type="button" className="icon-btn" onClick={() => setShow((x) => !x)} aria-label={show ? "Hide" : "Show"} title={show ? "Hide" : "Show"}>
                    <EyeIcon open={!show} />
                  </button>
                  <button type="button" className="btn" onPointerDown={(e) => e.stopPropagation()} onClick={() => setGen((g) => !g)} aria-expanded={gen}>
                    Generate
                  </button>
                </span>
                {s && <span className="pw-strength" data-level={s.label}>{s.label}</span>}
                {gen && (
                  <Generator
                    onClose={() => setGen(false)}
                    onUse={(p) => {
                      setPassword(p);
                      setShow(true);
                      setGen(false);
                    }}
                  />
                )}
              </div>
              <label className="field">
                One-time code key
                <input className="input pw-mono" value={totp} onChange={(e) => setTotp(e.target.value)} placeholder="Optional 2FA key" spellCheck={false} autoCapitalize="characters" autoCorrect="off" aria-invalid={!!totpError || undefined} data-pw-ignore />
              </label>
              <label className="field">
                Fill on
                <select className="select" value={match} onChange={(e) => setMatch(e.target.value as MatchMode)}>
                  {MATCH_MODES.map((m) => (
                    <option key={m} value={m}>
                      {MATCH_LABEL[m]}
                    </option>
                  ))}
                </select>
              </label>
            </>
          )}
          <label className="field">
            Folder
            <input className="input" list="pw-folders" value={folder} onChange={(e) => setFolder(e.target.value)} maxLength={200} data-pw-ignore />
            <datalist id="pw-folders">
              {folders.map((f) => (
                <option key={f} value={f} />
              ))}
            </datalist>
          </label>
          <label className="field">
            Notes
            <textarea className="input pw-notes-input" value={notes} onChange={(e) => setNotes(e.target.value)} rows={type === "note" ? 8 : 3} maxLength={20000} data-pw-ignore />
          </label>
          {error && <div className="pw-error" role="alert">{error}</div>}
          <div className="pw-acts">
            <button className="btn btn-primary" type="submit" disabled={busy}>
              {busy ? "Saving…" : "Save"}
            </button>
            <button className="btn" type="button" onClick={leave}>
              Cancel
            </button>
            {prev && (
              <button className="btn btn-danger pw-delete" type="button" onClick={remove} disabled={busy}>
                {confirmDelete ? "Delete for good" : "Delete"}
              </button>
            )}
          </div>
        </form>
      </div>
    </div>
  );
}

function ImportDialog({ onClose }: { onClose: () => void }) {
  const [text, setText] = useState<string | null>(null);
  const [fileName, setFileName] = useState("");
  const [decode, setDecode] = useState(true);
  const [busy, setBusy] = useState(false);
  const [progress, setProgress] = useState<{ done: number; total: number } | null>(null);
  const [result, setResult] = useState<{ added: number; duplicates: number } | null>(null);
  const [error, setError] = useState("");
  const [drag, setDrag] = useState(false);
  const parsed: ImportResult | null = useMemo(() => (text === null ? null : parseLastPass(text, { decodePasswords: decode })), [text, decode]);
  useEffect(() => {
    const k = (e: KeyboardEvent) => e.key === "Escape" && !busy && onClose();
    window.addEventListener("keydown", k);
    return () => window.removeEventListener("keydown", k);
  }, [busy, onClose]);

  const read = async (f: File | undefined) => {
    if (!f) return;
    if (f.size > 50 * 1024 * 1024) return setError("This file is over 50 MB. Is it the LastPass CSV?");
    setError("");
    setFileName(f.name);
    setText(await f.text());
  };
  const run = async () => {
    if (!parsed || parsed.error || busy) return;
    setBusy(true);
    setError("");
    try {
      let items = parsed.rows.map(({ item }) => item);
      if (decode) {
        // a password LastPass wrote with &amp;: the file's own form stays as an earlier password, so nothing is lost if it was real
        const plain = parseLastPass(text!, { decodePasswords: false }).rows;
        items = items.map((it, i) => (plain[i] && plain[i].item.password !== it.password ? { ...it, history: [{ password: plain[i].item.password, until: Date.now() }] } : it));
      }
      setResult(await V.importItems(items, (done, total) => setProgress({ done, total })));
    } catch (e) {
      setError(`${e instanceof Error ? e.message : "The import stopped."} What was saved stays saved: press Import again to add the rest (what is already in the vault is skipped).`);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="modal-backdrop" onPointerDown={(e) => e.target === e.currentTarget && !busy && onClose()} role="dialog" aria-modal="true" aria-label="Import from LastPass">
      <div className="card modal-sheet pw-dialog">
        <div className="modal-head">
          <div className="modal-title">Import from LastPass</div>
          {!busy && (
            <button className="icon-btn" onClick={onClose} aria-label="Close" title="Close">
              ×
            </button>
          )}
        </div>
        <div className="pw-form">
          {result ? (
            <>
              <div className="notice notice-good">
                Imported {result.added.toLocaleString("en")} item{result.added === 1 ? "" : "s"}
                {result.duplicates ? `, ${result.duplicates.toLocaleString("en")} already saved were skipped` : ""}.
              </div>
              <p className="pw-text">Now delete the CSV file (and empty the Trash): it holds every password in plain text.</p>
              <div className="pw-acts">
                <button className="btn btn-primary" onClick={onClose}>
                  Done
                </button>
              </div>
            </>
          ) : (
            <>
              <p className="pw-text">In LastPass: Advanced options &gt; Export &gt; LastPass CSV File. The file is read and sealed in this browser; it is never uploaded as it is.</p>
              <label
                className="pw-drop"
                data-drag={drag || undefined}
                onDragOver={(e) => {
                  e.preventDefault();
                  setDrag(true);
                }}
                onDragLeave={() => setDrag(false)}
                onDrop={(e) => {
                  e.preventDefault();
                  setDrag(false);
                  read(e.dataTransfer.files[0]);
                }}
              >
                <input type="file" accept=".csv,text/csv" onChange={(e) => read(e.target.files?.[0])} disabled={busy} />
                {fileName ? fileName : "Drop the CSV file here, or press to pick it"}
              </label>
              {parsed?.error && <div className="pw-error">{parsed.error}</div>}
              {parsed && !parsed.error && (
                <div className="pw-summary">
                  <div>
                    {parsed.logins.toLocaleString("en")} logins, {parsed.notes.toLocaleString("en")} notes, {parsed.folders.length} folders
                    {parsed.withTotp ? `, ${parsed.withTotp} with one-time codes` : ""}
                  </div>
                  {parsed.skipped.length > 0 && (
                    <div className="pw-muted">
                      {parsed.skipped.length} row{parsed.skipped.length === 1 ? "" : "s"} left out ({parsed.skipped.slice(0, 3).map((s) => `line ${s.line}: ${s.why}`).join("; ")}
                      {parsed.skipped.length > 3 ? "…" : ""})
                    </div>
                  )}
                  {parsed.entityPasswords > 0 && (
                    <label className="check-label">
                      <input type="checkbox" checked={decode} onChange={(e) => setDecode(e.target.checked)} disabled={busy} />
                      {parsed.entityPasswords} password{parsed.entityPasswords === 1 ? " has" : "s have"} &amp;amp; or &amp;lt; in it: LastPass writes &amp; that way. Turn them back (the file&apos;s form is kept as an earlier password)
                    </label>
                  )}
                </div>
              )}
              {progress && (
                <div className="pw-progress" role="progressbar" aria-valuemin={0} aria-valuemax={progress.total} aria-valuenow={progress.done}>
                  <div style={{ width: `${progress.total ? (100 * progress.done) / progress.total : 100}%` }} />
                  <span className="pw-muted tnum">
                    Saved {progress.done.toLocaleString("en")} of {progress.total.toLocaleString("en")}
                  </span>
                </div>
              )}
              {error && <div className="pw-error">{error}</div>}
              <div className="pw-acts">
                <button className="btn btn-primary" disabled={!parsed || !!parsed.error || busy || !parsed.rows.length} onClick={run}>
                  {busy ? "Importing…" : parsed && !parsed.error ? `Import ${parsed.rows.length.toLocaleString("en")} items` : "Import"}
                </button>
                {!busy && (
                  <button className="btn" onClick={onClose}>
                    Cancel
                  </button>
                )}
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  );
}

// ---------- security: the browsers, the Emergency Kit, the master password, the export, the log ----------

type ChromeRuntime = { sendMessage: (id: string, msg: unknown, cb: (r: unknown) => void) => void; lastError?: { message?: string } };
const chromeRuntime = (): ChromeRuntime | null => (globalThis as unknown as { chrome?: { runtime?: ChromeRuntime } }).chrome?.runtime ?? null;

function askExtension<T>(msg: unknown, ms = 1500): Promise<T | null> {
  const rt = chromeRuntime();
  if (!rt?.sendMessage || !PASSWORDS_EXTENSION_ID) return Promise.resolve(null);
  return new Promise((resolve) => {
    const t = setTimeout(() => resolve(null), ms);
    try {
      rt.sendMessage(PASSWORDS_EXTENSION_ID, msg, (r) => {
        clearTimeout(t);
        void rt.lastError; // not installed: "Could not establish connection"
        resolve((r as T) ?? null);
      });
    } catch {
      clearTimeout(t);
      resolve(null);
    }
  });
}

function defaultDeviceName(): string {
  const ua = navigator.userAgent;
  const os = /iPhone|iPad/.test(ua) ? "iPhone" : /Mac/.test(ua) ? "Mac" : /Windows/.test(ua) ? "Windows" : /Android/.test(ua) ? "Android" : "computer";
  return `Chrome on ${os}`;
}

/** "Are you sure?" before a password (or note) is deleted. Every earlier version stays on the server. */
function DeleteDialog({ entry, onClose, onDeleted }: { entry: V.Entry; onClose: () => void; onDeleted: () => void }) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  useEffect(() => {
    const k = (e: KeyboardEvent) => e.key === "Escape" && !busy && onClose();
    window.addEventListener("keydown", k);
    return () => window.removeEventListener("keydown", k);
  }, [busy, onClose]);
  const remove = async () => {
    if (busy) return;
    setBusy(true);
    setError("");
    try {
      await V.deleteItems([entry.id]);
      onDeleted();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Could not delete. Try again.");
      setBusy(false);
    }
  };
  const what = entry.item.type === "note" ? "note" : "password";
  return (
    <div className="modal-backdrop" onPointerDown={(e) => e.target === e.currentTarget && !busy && onClose()} role="alertdialog" aria-modal="true" aria-label={`Delete this ${what}?`}>
      <div className="card modal-sheet pw-dialog pw-confirm">
        <div className="modal-head">
          <div className="modal-title">Are you sure you want to delete this {what}?</div>
        </div>
        <div className="pw-form">
          <div className="pw-text">
            <span className="pw-strong">{titleOf(entry.item)}</span>
            {entry.item.username ? ` · ${entry.item.username}` : ""}
          </div>
          {error && <div className="pw-error" role="alert">{error}</div>}
          <div className="pw-acts">
            <button className="btn btn-danger" onClick={remove} disabled={busy} autoFocus>
              {busy ? "Deleting…" : "Delete"}
            </button>
            <button className="btn" onClick={onClose} disabled={busy}>
              Cancel
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}

function ConnectDialog({ email, onClose }: { email: string; onClose: () => void }) {
  useEffect(() => {
    const k = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", k);
    return () => window.removeEventListener("keydown", k);
  }, [onClose]);
  return (
    <div className="modal-backdrop" onPointerDown={(e) => e.target === e.currentTarget && onClose()} role="dialog" aria-modal="true" aria-label="Connect the Chrome extension">
      <div className="card modal-sheet pw-dialog">
        <div className="modal-head">
          <div className="modal-title">Connect the Chrome extension</div>
          <button className="icon-btn" onClick={onClose} aria-label="Close" title="Close">
            ×
          </button>
        </div>
        <div className="px-pad pw-connect">
          <ExtensionConnect email={email} />
        </div>
      </div>
    </div>
  );
}

/** Install / connect the Chrome extension: one click for this Chrome (signed in here = allowed), or a connect code
 *  to paste into another browser's extension. Used by the Connect pop-up on the vault and by Security. */
function ExtensionConnect({ email, onChange }: { email: string; onChange?: () => void }) {
  const [ext, setExt] = useState<{ version: string; paired: boolean; owner?: string; deviceId?: string } | null | "none">(null);
  const [name, setName] = useState(defaultDeviceName);
  const [pairing, setPairing] = useState("");
  const [manual, setManual] = useState<string | null>(null);

  const ping = useCallback(async () => {
    const r = await askExtension<{ version: string; paired: boolean; owner?: string; deviceId?: string }>({ type: "hello" });
    setExt(r ?? "none");
  }, []);
  useEffect(() => {
    ping();
  }, [ping]);

  const [busy, setBusy] = useState(false);
  const connect = async () => {
    if (busy) return;
    setBusy(true);
    setPairing("Connecting…");
    const old = ext && ext !== "none" && ext.paired && ext.owner === email ? ext.deviceId : undefined;
    try {
      const sk = V.localSecretKey(email);
      if (!sk) throw new Error("This browser has no Secret Key saved. Unlock with the Secret Key first.");
      const d = await V.pairDevice(name);
      const r = await askExtension<{ ok?: boolean; error?: string }>({ type: "pair", token: d.token, deviceId: d.id, owner: email, server: location.origin, secretKey: sk, name }, 5000);
      if (!r?.ok) {
        await V.revokeDevice(d.id).catch(() => {});
        throw new Error(r?.error || "The extension did not answer. Is it installed in this Chrome?");
      }
      if (old && old !== d.id) await V.revokeDevice(old).catch(() => {}); // "Connect again": the old token of this browser stops
      await ping();
      onChange?.();
      setPairing("Connected. Open the extension and unlock it with your master password.");
    } catch (e) {
      setPairing(e instanceof Error ? e.message : "Could not connect.");
    } finally {
      setBusy(false);
    }
  };
  const manualCode = async () => {
    if (busy || manual) return;
    const sk = V.localSecretKey(email);
    if (!sk) return setPairing("This browser has no Secret Key saved.");
    setBusy(true);
    try {
      const d = await V.pairDevice(`${name} (code)`);
      setManual(btoa(JSON.stringify({ t: d.token, d: d.id, o: email, s: location.origin, k: sk })));
      onChange?.();
    } catch (e) {
      setPairing(e instanceof Error ? e.message : "Could not make a code.");
    } finally {
      setBusy(false);
    }
  };

  return (
        <div className="pw-stack">
          {ext === null ? (
            <span className="pw-muted">Looking for the extension…</span>
          ) : ext === "none" ? (
            <>
              <ol className="pw-steps">
                <li>
                  On your computer, in this project: <span className="pw-mono">npm run extension:build</span> (once:{" "}
                  <span className="pw-mono">npm run extension:setup -- --site {typeof location !== "undefined" ? location.origin : "https://your-app"}</span> first).
                </li>
                <li>
                  Open <span className="pw-mono">chrome://extensions</span> (Yandex: <span className="pw-mono">browser://extensions</span>), turn on Developer mode (top right), press Load unpacked, pick the folder <span className="pw-mono">extension/app</span>.
                </li>
                <li>Come back here and press Check again, then Connect.</li>
              </ol>
              <div className="pw-acts">
                <button className="btn" onClick={ping}>
                  Check again
                </button>
              </div>
            </>
          ) : (
            <>
              <div>
                Installed, version {ext.version}
                {ext.version !== PASSWORDS_EXTENSION_VERSION && <span className="pw-warn"> (version {PASSWORDS_EXTENSION_VERSION} is out: run npm run extension:build, then reload the extension)</span>}
                {ext.paired ? ` · connected to ${ext.owner}` : " · not connected"}
              </div>
              <div className="pw-input-row pw-pair">
                <input className="input" value={name} onChange={(e) => setName(e.target.value)} aria-label="Name of this browser" maxLength={60} data-pw-ignore />
                <button className="btn btn-primary" onClick={connect} disabled={busy}>
                  {ext.paired ? "Connect again" : "Connect this browser"}
                </button>
              </div>
            </>
          )}
          {pairing && <div className="pw-text">{pairing}</div>}
          <div>
            <button className="link-btn" onClick={manualCode}>
              Another browser: make a connect code
            </button>
            {manual && (
              <div className="pw-stack">
                <span className="pw-muted">Paste it into the extension&apos;s &quot;Connect with a code&quot;. It holds the Secret Key: don&apos;t send it through chats.</span>
                <span className="pw-input-row">
                  <input className="input pw-mono" readOnly value={manual} onFocus={(e) => e.target.select()} data-pw-ignore />
                  <CopyButton value={manual} label="the connect code" secret />
                </span>
              </div>
            )}
          </div>
        </div>
  );
}

function SecurityView({ email }: { email: string }) {
  const [data, setData] = useState<{ devices: V.Device[]; events: V.VaultEvent[] } | null>(null);
  const [error, setError] = useState("");
  const refresh = useCallback(async () => {
    try {
      setData(await V.devices());
      setError("");
    } catch (e) {
      setError(e instanceof Error ? e.message : "Could not load.");
    }
  }, []);
  useEffect(() => {
    refresh();
  }, [refresh]);
  const live = data?.devices.filter((d) => !d.revoked_at) ?? [];
  return (
    <div className="pw">
      <PageHead title="Security" actions={<button className="btn" onClick={() => V.lock()}>Lock</button>} />
      {error && <div className="notice notice-warn pw-notice">{error}</div>}

      <section className="card pw-card">
        <div className="card-head card-bar">
          <div className="card-title">Chrome extension</div>
        </div>
        <div className="px-pad">
          <ExtensionConnect email={email} onChange={refresh} />
        </div>
      </section>

      <section className="card pw-card">
        <div className="card-head card-bar">
          <div className="card-title">Connected browsers</div>
        </div>
        {!data ? (
          <div className="empty">Loading…</div>
        ) : live.length === 0 ? (
          <div className="empty">None yet.</div>
        ) : (
          <ul className="pw-devs">
            {live.map((d) => (
              <li key={d.id}>
                <span className="pw-break">{d.name}</span>
                <span className="pw-muted">
                  added {when(d.created_at)} · last used {when(d.last_seen_at)}
                  {d.last_ip ? ` · ${d.last_ip}` : ""}
                </span>
                <button className="btn btn-sm" onClick={() => V.revokeDevice(d.id).then(refresh, (e) => setError(e.message))}>
                  Remove
                </button>
              </li>
            ))}
          </ul>
        )}
      </section>

      <KitAndPassword email={email} />

      <section className="card pw-card">
        <div className="card-head card-bar">
          <div className="card-title">Access log</div>
        </div>
        {!data ? (
          <div className="empty">Loading…</div>
        ) : (
          <div className="table-wrap">
            <table className="dtable pw-log">
              <thead>
                <tr>
                  <th>When</th>
                  <th>Who</th>
                  <th>What</th>
                  <th>IP</th>
                </tr>
              </thead>
              <tbody>
                {data.events.map((e, i) => (
                  <tr key={i}>
                    <td className="tnum">{new Date(e.at).toLocaleString("en", { month: "short", day: "numeric", hour: "numeric", minute: "2-digit" })}</td>
                    <td>{e.actor === "web" ? "This site" : e.actor.replace(/^device:/, "")}</td>
                    <td>
                      {e.action}
                      {e.detail ? ` · ${e.detail}` : ""}
                    </td>
                    <td className="tnum">{e.ip}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}

function KitAndPassword({ email }: { email: string }) {
  const [mode, setMode] = useState<"" | "kit" | "password" | "export">("");
  const [pw, setPw] = useState("");
  const [next, setNext] = useState("");
  const [again, setAgain] = useState("");
  const [msg, setMsg] = useState("");
  const [busy, setBusy] = useState(false);
  const [shownKey, setShownKey] = useState("");
  const reset = (m: typeof mode) => {
    setMode(m);
    setPw("");
    setNext("");
    setAgain("");
    setMsg("");
    setShownKey("");
  };
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (busy) return;
    setBusy(true);
    setMsg("");
    try {
      if (mode === "password") {
        if (next.length < 10 || strength(next).label === "Weak") throw new Error("The new password is too easy to guess. Make it longer.");
        if (next !== again) throw new Error("The two new passwords are different.");
        await V.changePassword(pw, next);
        setMsg("Changed. Other browsers keep working until they lock; then they ask for the new password.");
        setPw("");
        setNext("");
        setAgain("");
      } else {
        if (!(await V.checkPassword(pw))) throw new Error("Wrong master password.");
        if (mode === "kit") {
          const sk = V.localSecretKey(email);
          if (!sk) throw new Error("This browser has no Secret Key saved (private mode?). Unlock with the Secret Key from your kit first.");
          setShownKey(sk);
          download("Passwords - Emergency Kit.html", kitHtml(email, sk), "text/html");
        } else {
          const items = V.vaultState().entries.map((x) => x.item);
          download(`Passwords export ${new Date().toISOString().slice(0, 10)}.csv`, toCsv(items), "text/csv");
          setMsg(`Exported ${items.length} items. The file holds every password in plain text: import it into the other manager, don't open it in Excel or Numbers (a saved value can act as a formula there), and delete it when you are done.`);
        }
        setPw("");
      }
    } catch (err) {
      setMsg(err instanceof WrongPassword ? "Wrong master password." : err instanceof Error ? err.message : "Failed.");
    } finally {
      setBusy(false);
    }
  };
  return (
    <section className="card pw-card">
      <div className="card-head card-bar">
        <div className="card-title">Master password and Secret Key</div>
      </div>
      <div className="px-pad pw-stack">
        <div className="pw-acts">
          <button className="btn" aria-pressed={mode === "kit"} onClick={() => reset(mode === "kit" ? "" : "kit")}>
            Emergency Kit
          </button>
          <button className="btn" aria-pressed={mode === "password"} onClick={() => reset(mode === "password" ? "" : "password")}>
            Change master password
          </button>
          <button className="btn" aria-pressed={mode === "export"} onClick={() => reset(mode === "export" ? "" : "export")}>
            Export CSV
          </button>
        </div>
        {mode && (
          <form className="pw-form pw-narrow" onSubmit={submit}>
            <input type="text" name="username" autoComplete="username" value={email} readOnly hidden />
            <PasswordInput label={mode === "password" ? "Current master password" : "Master password"} value={pw} onChange={setPw} autoFocus autoComplete="current-password" />
            {mode === "password" && (
              <>
                <PasswordInput label="New master password" value={next} onChange={setNext} autoComplete="new-password" />
                {next && <div className="pw-strength" data-level={strength(next).label}>{strength(next).label}</div>}
                <PasswordInput label="New one again" value={again} onChange={setAgain} autoComplete="new-password" />
              </>
            )}
            {shownKey && (
              <div className="pw-sk pw-mono" aria-label="Secret Key">
                {shownKey}
              </div>
            )}
            {msg && <div className="pw-text">{msg}</div>}
            <div className="pw-acts">
              <button className="btn btn-primary" type="submit" disabled={busy || !pw}>
                {busy ? "Checking…" : mode === "kit" ? "Show and download" : mode === "password" ? "Change" : "Download CSV"}
              </button>
            </div>
          </form>
        )}
      </div>
    </section>
  );
}

// ---------- the page ----------

export default function Passwords({ section, item }: { section: Section; item?: string }) {
  const { access } = useAuth();
  const email = access.email;
  const v = V.useVault();
  useEffect(() => {
    V.load(email);
  }, [email]);

  if (v.phase === "loading" || v.email !== email) return <div className="card empty" role="status">Loading the vault…</div>;
  if (v.phase === "error")
    return (
      <div className="card empty" role="alert">
        <div>{v.error}</div>
        <button className="btn pw-retry" onClick={() => V.load(email)}>
          Try again
        </button>
      </div>
    );
  if (v.phase === "none") return <CreateVault email={email} />;
  if (v.phase === "locked") return <Unlock email={email} />;
  return section === "security" ? <SecurityView email={email} /> : <VaultView openId={item} />;
}
