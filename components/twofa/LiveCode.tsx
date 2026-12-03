"use client";

// The live 6-digit code of one 2FA account (a ring for the seconds left, Copy).
import { useCallback, useEffect, useRef, useState } from "react";
import "./twofa.css";
import { CheckIcon, CopyIcon } from "../icons";
import { api } from "@/lib/auth/client";
import { spaced, type TwoFaAccount } from "@/lib/twofa";

/** The time left in this code, as a ring that empties. */
export function Ring({ left, period }: { left: number; period: number }) {
  const r = 7;
  const c = 2 * Math.PI * r;
  return (
    <svg className="tf-ring" width="18" height="18" viewBox="0 0 18 18" role="img" aria-label={`${left} seconds left`}>
      <title>{`${left} seconds left`}</title>
      <circle cx="9" cy="9" r={r} className="tf-ring-track" />
      <circle cx="9" cy="9" r={r} className="tf-ring-time" strokeDasharray={c} strokeDashoffset={c * (1 - Math.min(1, left / period))} transform="rotate(-90 9 9)" />
    </svg>
  );
}

/** The code to show now: the current one, or the next one once the window has passed (before the reload lands). */
export function shown(a: TwoFaAccount, t: number): { code: string; left: number } {
  const step = a.period * 1000;
  const [code, end] = t < a.until ? [a.code, a.until] : [a.next, a.until + step];
  return { code, left: Math.max(0, Math.ceil((end - t) / 1000)) };
}

export async function copyText(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    return false;
  }
}

/** Every 2FA account with its codes, kept fresh: reloads when a code runs out and when the tab comes back. */
export function useTwoFa(): { accounts: TwoFaAccount[] | null; error: string; t: number } {
  const [data, setData] = useState<{ accounts: TwoFaAccount[]; offset: number } | null>(null);
  const [error, setError] = useState("");
  const [now, setNow] = useState(() => Date.now());
  const loading = useRef(false);
  const load = useCallback(async () => {
    if (loading.current) return;
    loading.current = true;
    try {
      const sent = Date.now();
      const res = await api("/api/2fa");
      const body = await res.json().catch(() => ({}));
      if (!res.ok) return setError(body.error || "2FA could not be loaded");
      setError("");
      setData({ accounts: body.accounts ?? [], offset: Number(body.now) - (sent + Date.now()) / 2 });
    } catch {
      setError("2FA could not be loaded");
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
  const t = now + (data?.offset ?? 0);
  const due = data?.accounts.some((a) => a.code && t >= a.until + 500);
  useEffect(() => {
    if (due) load();
  }, [due, load]);
  return { accounts: data?.accounts ?? null, error, t };
}

/** One code: the number (a click copies it), the ring, Copy. */
export function CodeRow({ a, t }: { a: TwoFaAccount; t: number }) {
  const [copied, setCopied] = useState(false);
  const { code, left } = shown(a, t);
  const copy = async () => {
    if (!code || !(await copyText(code))) return;
    setCopied(true);
    setTimeout(() => setCopied(false), 1500);
  };
  if (!code) return <span className="tf-broken">The key can&apos;t be opened</span>;
  return (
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
  );
}
