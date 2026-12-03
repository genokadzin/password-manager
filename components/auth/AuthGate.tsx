"use client";

// Signed out = the sign-in screen and nothing else. Signed in = the app, with useAuth() giving the email + sign out.
// The server checks every request again (lib/auth/server.ts: Supabase Auth + ALLOWED_EMAILS).
import { createContext, useContext, useEffect, useState, type FormEvent, type ReactNode } from "react";
import { AuthError, authConfig, currentSession, onSession, signIn, signOut, type Session } from "@/lib/auth/client";

interface AuthValue {
  access: { email: string };
  signOut: () => Promise<void>;
}
const AuthContext = createContext<AuthValue | null>(null);

export function useAuth(): AuthValue {
  const v = useContext(AuthContext);
  if (!v) throw new Error("useAuth outside AuthGate");
  return v;
}

function SignIn() {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (busy) return;
    setBusy(true);
    setError("");
    try {
      await signIn(email, password);
    } catch (err) {
      setError(err instanceof AuthError ? err.message : "Could not sign in. Try again.");
      setBusy(false);
    }
  };
  return (
    <div className="auth-screen">
      <form className="card auth-card" onSubmit={submit}>
        <h1 className="auth-title">Passwords</h1>
        <label className="field">
          Email
          <input className="input" name="email" type="email" autoComplete="username" value={email} onChange={(e) => setEmail(e.target.value)} required autoFocus />
        </label>
        <label className="field">
          Password
          <input className="input" name="password" type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} required />
        </label>
        {error && <div className="auth-err" role="alert">{error}</div>}
        <button className="btn btn-primary" type="submit" disabled={busy}>
          {busy ? "Signing in…" : "Sign in"}
        </button>
      </form>
    </div>
  );
}

export default function AuthGate({ children }: { children: ReactNode }) {
  const [session, setSession] = useState<Session | null | undefined>(undefined);
  useEffect(() => {
    setSession(currentSession());
    return onSession(setSession);
  }, []);
  if (session === undefined) return null;
  if (!authConfig())
    return (
      <div className="auth-screen">
        <div className="card auth-card">Sign-in is not configured: set NEXT_PUBLIC_SUPABASE_URL and NEXT_PUBLIC_SUPABASE_ANON_KEY (see the README).</div>
      </div>
    );
  if (!session) return <SignIn />;
  return <AuthContext.Provider value={{ access: { email: session.user.email }, signOut }}>{children}</AuthContext.Provider>;
}
