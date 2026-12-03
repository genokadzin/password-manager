"use client";

// The frame: a sidebar on a computer (Passwords, Security, 2FA codes; theme + sign out at the bottom), a top bar with a
// menu sheet on a phone. Hash routes: #passwords, #passwords/<item id>, #passwords/security, #2fa.
import { useEffect, useState, type ReactNode } from "react";
import { CloseIcon, MoonIcon, SunIcon } from "../icons";
import { useAuth } from "../auth/AuthGate";
import "./shell.css";

export type Route = { tool: "passwords"; section: "vault" | "security"; item?: string } | { tool: "twofa" };

export function parseHash(hash: string): Route {
  const [head = "", sub] = hash.replace(/^#\/?/, "").split("/");
  if (head === "2fa") return { tool: "twofa" };
  if (sub === "security") return { tool: "passwords", section: "security" };
  if (sub && /^[0-9a-f-]{36}$/i.test(sub)) return { tool: "passwords", section: "vault", item: sub.toLowerCase() };
  return { tool: "passwords", section: "vault" };
}

const ITEMS = [
  { hash: "#passwords", label: "Vault", is: (r: Route) => r.tool === "passwords" && r.section === "vault" },
  { hash: "#passwords/security", label: "Security", is: (r: Route) => r.tool === "passwords" && r.section === "security" },
  { hash: "#2fa", label: "2FA codes", is: (r: Route) => r.tool === "twofa" },
];

function MenuIcon() {
  return (
    <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6" aria-hidden>
      <path d="M3 7h18M3 12h18M3 17h18" />
    </svg>
  );
}

function Nav({ route, dark, onTheme, onNavigate, onClose }: { route: Route; dark: boolean; onTheme: () => void; onNavigate?: () => void; onClose?: () => void }) {
  const { access, signOut } = useAuth();
  return (
    <nav className="nav" aria-label="Main">
      <div className="nav-brand">
        <b>Passwords</b>
        {onClose && (
          <button className="icon-btn" onClick={onClose} aria-label="Close menu">
            <CloseIcon />
          </button>
        )}
      </div>
      <div className="nav-group">
        {ITEMS.map((i) => (
          <a key={i.hash} href={i.hash} className="side-item" aria-current={i.is(route) ? "page" : undefined} onClick={onNavigate}>
            {i.label}
          </a>
        ))}
      </div>
      <div className="nav-foot">
        <button className="side-item nav-plain" onClick={onTheme} aria-pressed={!dark}>
          {dark ? <SunIcon size={14} /> : <MoonIcon size={14} />}
          {dark ? "Light mode" : "Dark mode"}
        </button>
        <button className="side-item nav-plain" onClick={() => signOut()} title={access.email}>
          Sign out
        </button>
      </div>
    </nav>
  );
}

export default function Shell({ route, children }: { route: Route; children: ReactNode }) {
  const [dark, setDark] = useState(true);
  const [menu, setMenu] = useState(false);
  useEffect(() => setDark(document.documentElement.getAttribute("data-theme") !== "light"), []);
  const toggleTheme = () => {
    const next = dark ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", next);
    try {
      localStorage.setItem("pm-theme", next);
    } catch {
      /* private mode */
    }
    setDark(!dark);
  };
  const title = ITEMS.find((i) => i.is(route))?.label ?? "Passwords";
  return (
    <div className="shell">
      <aside className="side">
        <Nav route={route} dark={dark} onTheme={toggleTheme} />
      </aside>
      <header className="topbar">
        <button className="icon-btn" aria-label="Open menu" aria-expanded={menu} onClick={() => setMenu(true)}>
          <MenuIcon />
        </button>
        <span className="pm-topbar-title">{title}</span>
      </header>
      {menu && (
        <div className="nav-sheet" role="dialog" aria-modal="true" aria-label="Menu">
          <Nav route={route} dark={dark} onTheme={toggleTheme} onNavigate={() => setMenu(false)} onClose={() => setMenu(false)} />
        </div>
      )}
      <main className="main">
        <div className="main-inner">{children}</div>
      </main>
    </div>
  );
}
