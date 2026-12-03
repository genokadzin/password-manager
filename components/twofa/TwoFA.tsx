"use client";

// 2FA codes. Add an account (service, account name, the key or the QR link), see its live 6-digit code, copy it. Keys
// are saved encrypted on the server and never come back to the page: the page gets each account's current and next
// code from /api/2fa and switches to the next one on time. While typing a new key the page makes the code itself
// (lib/twofa.ts), so it can be checked before saving. Backup codes (up to 5) are typed under the key.
import { useCallback, useEffect, useMemo, useRef, useState, type ClipboardEvent, type FormEvent } from "react";
import "./twofa.css";
import PageHead from "../shell/PageHead";
import { CopyIcon, CheckIcon, PlatformIcon, PlusIcon, SearchIcon } from "../icons";
import { api } from "@/lib/auth/client";
import { copyText, Ring, shown } from "./LiveCode";
import { BACKUP_SLOTS, base32Decode, byService, cleanBackupCodes, codesAt, LIMITS, parseKeyInput, SERVICES, serviceLogo, spaced, splitBackupPaste, type TwoFaAccount } from "@/lib/twofa";

interface Loaded {
  accounts: TwoFaAccount[];
  offset: number; // server clock - this device's clock, so a phone with a wrong clock still shows the right code
  writable: boolean;
}

type Editing = { mode: "add" } | { mode: "edit"; account: TwoFaAccount };

const SEARCH_FROM = 6; // the search box shows once the list is this long

function EditIcon({ size = 14 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" aria-hidden fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="square">
      <path d="M4 20h4L19 9l-4-4L4 16v4zM13 7l4 4" />
    </svg>
  );
}

function Logo({ service }: { service: string }) {
  const p = serviceLogo(service);
  return (
    <span className="tf-logo" aria-hidden>
      {p ? <PlatformIcon platform={p} size={15} /> : (service.trim()[0] || "?").toUpperCase()}
    </span>
  );
}

async function loadBackup(id: string): Promise<string[] | { error: string }> {
  try {
    const res = await api(`/api/2fa?backup=${id}`);
    const out = await res.json().catch(() => ({}));
    if (!res.ok) return { error: out.error || "The backup codes could not be loaded." };
    return Array.isArray(out.codes) ? out.codes : [];
  } catch {
    return { error: "The backup codes could not be loaded. Check the connection." };
  }
}

/** A backup code as a button: a press copies it. */
function BackupCode({ code }: { code: string }) {
  const [copied, setCopied] = useState(false);
  const copy = async () => {
    if (!(await copyText(code))) return;
    setCopied(true);
    setTimeout(() => setCopied(false), 1500);
  };
  return (
    <button type="button" className="btn tf-backup-code" onClick={copy} title="Copy this backup code" aria-label={`Backup code ${code}, copy`}>
      <span className="tf-backup-text">{code}</span>
      {copied ? <CheckIcon size={14} /> : <CopyIcon size={14} />}
    </button>
  );
}

function Row({ a, t, onEdit }: { a: TwoFaAccount; t: number; onEdit: () => void }) {
  const [copied, setCopied] = useState(false);
  const [backup, setBackup] = useState<{ codes?: string[]; error?: string } | null>(null); // null = closed
  const { code, left } = shown(a, t);
  const copy = async () => {
    if (!code || !(await copyText(code))) return;
    setCopied(true);
    setTimeout(() => setCopied(false), 1500);
  };
  const toggleBackup = async () => {
    if (backup) return setBackup(null); // closing forgets them: the next open asks again
    setBackup({});
    const out = await loadBackup(a.id);
    setBackup((b) => (b ? (Array.isArray(out) ? { codes: out } : out) : b));
  };
  const added = a.createdBy ? `Added by ${a.createdBy}${a.createdAt ? `, ${new Date(a.createdAt).toLocaleDateString("en", { month: "short", day: "numeric" })}` : ""}` : undefined;
  const count = a.backupCount ?? 0;
  return (
    <li className="tf-item">
      <div className="tf-row">
        <Logo service={a.service} />
        <div className="tf-names" title={added}>
          <div className="tf-service">{a.service}</div>
          <div className="tf-account">{a.name}</div>
          {count > 0 && (
            <button type="button" className="tf-backup-toggle" onClick={toggleBackup} aria-expanded={!!backup} aria-controls={`tf-backup-${a.id}`}>
              {backup ? "Hide backup codes" : `${count} backup code${count === 1 ? "" : "s"}`}
            </button>
          )}
        </div>
        {code ? (
          <>
            <button className="tf-code" data-ending={left <= 5 || undefined} onClick={copy} title="Copy the code" aria-label={`Code ${code}, copy`}>
              {spaced(code)}
            </button>
            <Ring left={left} period={a.period} />
            <button className="btn tf-copy" onClick={copy} aria-label="Copy the code">
              {copied ? <CheckIcon size={14} /> : <CopyIcon size={14} />}
              <span className="tf-copy-text">{copied ? "Copied" : "Copy"}</span>
            </button>
          </>
        ) : (
          <span className="tf-broken">The key can&apos;t be opened</span>
        )}
        <button
          className="icon-btn tf-edit"
          onClick={() => {
            setBackup(null); // reopened after the edit, so it never shows codes that were just changed
            onEdit();
          }}
          aria-label={`Edit ${a.service} ${a.name}`}
          title="Edit"
        >
          <EditIcon />
        </button>
      </div>
      {backup && (
        <div className="tf-backup" id={`tf-backup-${a.id}`} aria-live="polite">
          {backup.error ? <span className="tf-broken">{backup.error}</span> : !backup.codes ? <span className="tf-broken">Loading…</span> : backup.codes.map((c, i) => <BackupCode key={`${i}-${c}`} code={c} />)}
        </div>
      )}
    </li>
  );
}

const emptySlots = () => Array.from({ length: BACKUP_SLOTS }, () => "");
const fillSlots = (codes: string[]) => emptySlots().map((_, i) => codes[i] ?? "");

function AccountDialog({ editing, onClose, onSaved, onDeleted }: { editing: Editing; onClose: () => void; onSaved: (a: TwoFaAccount) => void; onDeleted: (id: string) => void }) {
  const prev = editing.mode === "edit" ? editing.account : null;
  const [service, setService] = useState(prev?.service ?? "");
  const [name, setName] = useState(prev?.name ?? "");
  const [key, setKey] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<{ text: string; field?: string } | null>(null);
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [preview, setPreview] = useState<{ code: string; left: number } | null>(null);
  // Backup codes: 5 boxes. Editing an account that has some loads them first (until then the boxes wait).
  const hasBackup = !!prev?.backupCount;
  const [slots, setSlots] = useState<string[]>(emptySlots);
  const [savedSlots, setSavedSlots] = useState<string[]>(emptySlots);
  const [backupState, setBackupState] = useState<"ready" | "loading" | "failed">(hasBackup ? "loading" : "ready");
  const [backupNote, setBackupNote] = useState("");
  const first = useRef<HTMLInputElement>(null);
  const closeRef = useRef(onClose);
  closeRef.current = onClose;

  useEffect(() => {
    first.current?.focus(); // once, when the dialog opens (the page under it re-renders every second)
    const esc = (e: KeyboardEvent) => e.key === "Escape" && (e.stopPropagation(), closeRef.current());
    document.addEventListener("keydown", esc, true);
    return () => document.removeEventListener("keydown", esc, true);
  }, []);

  useEffect(() => {
    if (!prev || !hasBackup) return;
    let alive = true;
    loadBackup(prev.id).then((out) => {
      if (!alive) return;
      if (!Array.isArray(out)) {
        setBackupState("failed");
        setBackupNote(out.error);
        return;
      }
      setSlots(fillSlots(out));
      setSavedSlots(fillSlots(out));
      setBackupState("ready");
    });
    return () => {
      alive = false;
    };
  }, []); // once, for the account the dialog opened with

  const setSlot = (i: number, v: string) => {
    setSlots((s) => s.map((x, k) => (k === i ? v : x)));
    setBackupNote("");
    if (error?.field === "backup") setError(null);
  };

  // Pasting the whole list the service shows into one box fills that box and the ones after it.
  const pasteSlot = (i: number) => (e: ClipboardEvent<HTMLInputElement>) => {
    const codes = splitBackupPaste(e.clipboardData.getData("text"));
    if (codes.length < 2) return; // one code: a normal paste
    e.preventDefault();
    const room = BACKUP_SLOTS - i;
    setSlots((s) => s.map((x, k) => (k >= i && k - i < codes.length ? codes[k - i] : x)));
    setBackupNote(codes.length > room ? `${codes.length - room} more did not fit: there are ${BACKUP_SLOTS} boxes.` : "");
    if (error?.field === "backup") setError(null);
  };

  const parsed = useMemo(() => (key.trim() ? parseKeyInput(key) : null), [key]);

  // A pasted QR link names the service and the account: fill them in when the boxes are still empty.
  useEffect(() => {
    if (!parsed || "error" in parsed) return;
    if (parsed.issuer) setService((s) => s || parsed.issuer!);
    if (parsed.account) setName((n) => n || parsed.account!);
  }, [parsed]);

  // The live code of the key being typed, made here, so it can be checked (or typed into the service) before saving.
  useEffect(() => {
    if (!parsed || "error" in parsed) return setPreview(null);
    let alive = true;
    const secret = base32Decode(parsed.key);
    const tick = async () => {
      const now = Date.now();
      const c = await codesAt(secret, parsed, now);
      if (alive) setPreview({ code: c.code, left: Math.max(0, Math.ceil((c.until - now) / 1000)) });
    };
    tick();
    const t = setInterval(tick, 1000);
    return () => {
      alive = false;
      clearInterval(t);
    };
  }, [parsed]);

  async function submit(e: FormEvent) {
    e.preventDefault();
    if (busy) return;
    if (!prev && !key.trim()) return setError({ text: "Paste the key.", field: "key" });
    if (parsed && "error" in parsed) return setError({ text: parsed.error, field: "key" });
    const backup = cleanBackupCodes(slots);
    if (!Array.isArray(backup)) return setError({ text: backup.error, field: "backup" });
    setBusy(true);
    setError(null);
    try {
      const body: Record<string, string | string[]> = { service, name };
      if (key.trim()) body.key = key;
      // Backup codes go only when they changed (and were loaded: a failed load never wipes the saved ones).
      if (backupState === "ready" && backup.join("\n") !== (cleanBackupCodes(savedSlots) as string[]).join("\n")) body.backup = backup;
      const res = await api("/api/2fa", { method: prev ? "PATCH" : "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(prev ? { id: prev.id, ...body } : body) });
      const out = await res.json().catch(() => ({}));
      if (!res.ok) {
        setError({ text: out.error || "Could not save. Try again.", field: out.field });
        setBusy(false);
        return;
      }
      onSaved(out.account as TwoFaAccount);
    } catch {
      setError({ text: "Could not save. Check the connection and try again." });
      setBusy(false);
    }
  }

  async function remove() {
    if (!prev) return;
    if (!confirmDelete) return setConfirmDelete(true);
    setBusy(true);
    try {
      const res = await api(`/api/2fa?id=${prev.id}`, { method: "DELETE" });
      if (!res.ok) {
        const out = await res.json().catch(() => ({}));
        setError({ text: out.error || "Could not delete. Try again." });
        setBusy(false);
        return;
      }
      onDeleted(prev.id);
    } catch {
      setError({ text: "Could not delete. Check the connection and try again." });
      setBusy(false);
    }
  }

  const keyProblem = parsed && "error" in parsed ? parsed.error : error?.field === "key" ? error.text : null;
  const title = prev ? `Edit ${prev.service} key` : "Add a 2FA key";

  return (
    <div className="modal-backdrop" onClick={onClose} role="dialog" aria-modal="true" aria-label={title}>
      <div className="card modal-sheet tf-dialog" onClick={(e) => e.stopPropagation()}>
        <div className="modal-head">
          <div className="modal-title">{title}</div>
          <button className="icon-btn" onClick={onClose} aria-label="Close" title="Close">
            ×
          </button>
        </div>
        <form className="tf-form" onSubmit={submit} autoComplete="off">
          <label className="field">
            Service
            <input ref={first} className="input" list="tf-services" value={service} maxLength={LIMITS.service} placeholder="Instagram" onChange={(e) => setService(e.target.value)} aria-invalid={error?.field === "service" || undefined} />
            <datalist id="tf-services">
              {SERVICES.map((s) => (
                <option key={s} value={s} />
              ))}
            </datalist>
          </label>
          <label className="field">
            Account
            <input className="input" value={name} maxLength={LIMITS.name} placeholder="Username or email" onChange={(e) => setName(e.target.value)} aria-invalid={error?.field === "name" || undefined} />
          </label>
          <label className="field">
            Key
            <input
              className="input tf-key"
              value={key}
              maxLength={LIMITS.key}
              placeholder={prev ? "Leave empty to keep the saved key" : "The key, or the text of the QR code"}
              onChange={(e) => {
                setKey(e.target.value);
                if (error?.field === "key") setError(null);
              }}
              spellCheck={false}
              autoCapitalize="characters"
              autoCorrect="off"
              aria-invalid={!!keyProblem || undefined}
            />
          </label>
          {preview && (
            <div className="tf-preview" aria-live="polite">
              <span className="tf-preview-label">Code now</span>
              <span className="tf-code tf-code-static">{spaced(preview.code)}</span>
              <Ring left={preview.left} period={parsed && !("error" in parsed) ? parsed.period : 30} />
            </div>
          )}
          {(keyProblem || (error && error.field !== "key" && error.field !== "backup")) && <div className="tf-error">{keyProblem || error?.text}</div>}
          <fieldset className="field tf-backup-field" disabled={backupState !== "ready"}>
            <legend title={`Optional. The one-time codes the service gives with the key, for when the key is lost. Up to ${BACKUP_SLOTS}; pasting the whole list into one box fills the rest.`}>Backup codes</legend>
            <div className="tf-backup-slots">
              {slots.map((v, i) => (
                <input
                  key={i}
                  className="input tf-key"
                  value={v}
                  maxLength={LIMITS.backup}
                  placeholder={backupState === "loading" ? "Loading…" : `Code ${i + 1}`}
                  aria-label={`Backup code ${i + 1}`}
                  onChange={(e) => setSlot(i, e.target.value)}
                  onPaste={pasteSlot(i)}
                  spellCheck={false}
                  autoCapitalize="characters"
                  autoCorrect="off"
                  aria-invalid={error?.field === "backup" || undefined}
                />
              ))}
            </div>
            {(error?.field === "backup" || backupNote) && <div className={error?.field === "backup" || backupState === "failed" ? "tf-error" : "tf-note"}>{error?.field === "backup" ? error.text : backupNote}</div>}
          </fieldset>
          <div className="tf-acts">
            <button className="btn btn-primary" type="submit" disabled={busy}>
              {prev ? "Save" : "Add"}
            </button>
            <button className="btn" type="button" onClick={onClose}>
              Cancel
            </button>
            {prev && (
              <button className="btn btn-danger tf-delete" type="button" onClick={remove} disabled={busy}>
                {confirmDelete ? "Delete for good" : "Delete"}
              </button>
            )}
          </div>
        </form>
      </div>
    </div>
  );
}

export default function TwoFA() {
  const [data, setData] = useState<Loaded | null>(null);
  const [error, setError] = useState("");
  const [now, setNow] = useState(() => Date.now());
  const [query, setQuery] = useState("");
  const [editing, setEditing] = useState<Editing | null>(null);
  const loading = useRef(false);

  const load = useCallback(async () => {
    if (loading.current) return;
    loading.current = true;
    try {
      const sent = Date.now();
      const res = await api("/api/2fa");
      const body = await res.json().catch(() => ({}));
      if (!res.ok) {
        setError(body.error || "2FA could not be loaded. Try again.");
        return;
      }
      const back = Date.now();
      setError("");
      setData({ accounts: body.accounts ?? [], offset: Number(body.now) - (sent + back) / 2, writable: body.writable !== false });
    } catch {
      setError("2FA could not be loaded. Check the connection.");
    } finally {
      loading.current = false;
    }
  }, []);

  useEffect(() => {
    load();
    const t = setInterval(() => setNow(Date.now()), 1000);
    const back = () => document.visibilityState === "visible" && load();
    document.addEventListener("visibilitychange", back);
    return () => {
      clearInterval(t);
      document.removeEventListener("visibilitychange", back);
    };
  }, [load]);

  // Once any code has moved to its next one, fetch fresh pairs (the next one is already on screen meanwhile).
  const t = now + (data?.offset ?? 0);
  const due = data?.accounts.some((a) => a.code && t >= a.until + 500);
  useEffect(() => {
    if (due) load();
  }, [due, load]);

  const accounts = data?.accounts ?? [];
  const q = query.trim().toLowerCase();
  const list = q ? accounts.filter((a) => `${a.service} ${a.name}`.toLowerCase().includes(q)) : accounts;

  const close = useCallback(() => setEditing(null), []);
  const saved = (a: TwoFaAccount) => {
    setData((d) => (d ? { ...d, accounts: [...d.accounts.filter((x) => x.id !== a.id), a].sort(byService) } : d));
    setEditing(null);
  };
  const deleted = (id: string) => {
    setData((d) => (d ? { ...d, accounts: d.accounts.filter((x) => x.id !== id) } : d));
    setEditing(null);
  };

  return (
    <div className="tf">
      <PageHead
        title="Codes"
        actions={
          <button className="btn btn-primary" onClick={() => setEditing({ mode: "add" })} disabled={!data?.writable} title={data && !data.writable ? "This copy of the site has no database" : undefined}>
            <PlusIcon size={14} /> Add
          </button>
        }
      />

      {accounts.length >= SEARCH_FROM && (
        <label className="search tf-search">
          <SearchIcon />
          <input aria-label="Search 2FA accounts" placeholder="Search service or account…" value={query} onChange={(e) => setQuery(e.target.value)} />
        </label>
      )}

      {error && !data ? (
        <div className="card empty" role="alert">
          <div>{error}</div>
          <button className="btn mt-3" onClick={load}>
            Try again
          </button>
        </div>
      ) : !data ? (
        <div className="card empty" role="status">
          Loading codes…
        </div>
      ) : accounts.length === 0 ? (
        <div className="card empty">No 2FA keys yet. Press Add to save the first one.</div>
      ) : list.length === 0 ? (
        <div className="card empty">Nothing matches &quot;{query.trim()}&quot;.</div>
      ) : (
        <ul className="card tf-list">
          {list.map((a) => (
            <Row key={a.id} a={a} t={t} onEdit={() => setEditing({ mode: "edit", account: a })} />
          ))}
        </ul>
      )}

      {editing && <AccountDialog editing={editing} onClose={close} onSaved={saved} onDeleted={deleted} />}
    </div>
  );
}
