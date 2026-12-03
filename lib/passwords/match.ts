// Which saved logins belong to a page, and WHICH ONE to fill. Pure code (the extension's background and the tests).
// The second half fixes the classic multi-account bug of LastPass, 1Password and Bitwarden: with 20-30 Google accounts,
// they forget on the separate password screen which account was picked on the email screen and fill the first or the
// last-used one. Here the password screen is filled only when we KNOW the account: the email the page itself shows,
// the username already typed, or the pick made on the step before in this tab. Otherwise we ask. We never guess.
import { getDomain } from "tldts";
import type { Item } from "./items.ts";
import { parseUrl } from "./items.ts";

export interface Site {
  scheme: "http" | "https";
  host: string; // lowercase, no port
  port: string;
  /** The registrable domain ("google.com" for accounts.google.com, "vercel.app" never: a project's own name counts). */
  domain: string;
  href: string;
}

const LOCAL = /^(localhost|127\.0\.0\.1|\[::1\])$/;

export function siteOf(url: string): Site | null {
  const u = parseUrl(url);
  if (!u) return null;
  const host = u.hostname.toLowerCase().replace(/\.$/, "");
  const domain = (LOCAL.test(host) ? null : getDomain(host, { allowPrivateDomains: true })) || host;
  return { scheme: u.protocol === "https:" ? "https" : "http", host, port: u.port, domain, href: u.href };
}

/** A page where filling on its own is allowed: https, or this computer. */
export const secureSite = (s: Site) => s.scheme === "https" || LOCAL.test(s.host);

/** Sites that share one login (one account for all of them). Registrable domains. */
export const EQUIVALENT: string[][] = [
  ["google.com", "youtube.com", "gmail.com", "googlemail.com", "google.co.uk", "withgoogle.com"],
  ["apple.com", "icloud.com"],
  ["microsoft.com", "live.com", "outlook.com", "office.com", "microsoftonline.com", "microsoft365.com", "xbox.com", "skype.com", "bing.com", "msn.com"],
  ["amazon.com", "amazon.co.uk", "amazon.de", "amazon.ca", "audible.com"],
  ["facebook.com", "messenger.com", "meta.com"],
  ["x.com", "twitter.com"],
  ["atlassian.com", "atlassian.net", "bitbucket.org", "trello.com"],
  ["paypal.com", "paypal.me"],
  ["ebay.com", "ebay.co.uk", "ebay.de"],
  ["yahoo.com", "yahoo.co.uk", "aol.com"],
  ["steampowered.com", "steamcommunity.com"],
  ["linkedin.com", "lnkd.in"],
];
const EQUIV = new Map<string, number>();
EQUIVALENT.forEach((g, i) => g.forEach((d) => EQUIV.set(d, i)));

/** Two pages that share one login (the same site, or sister sites like icloud.com + apple.com). */
export function sameLogin(a: Site, b: Site): boolean {
  return a.domain === b.domain || (EQUIV.has(a.domain) && EQUIV.get(a.domain) === EQUIV.get(b.domain));
}

/** How well an item belongs to a page: 0 not at all, 1 an equivalent site, 2 the same site, 3 the same host, 4 the same address. */
export function matchScore(item: Pick<Item, "type" | "urls" | "match">, page: Site): number {
  if (item.type !== "login" || item.match === "never") return 0;
  let best = 0;
  for (const raw of item.urls) {
    const s = siteOf(raw);
    if (!s) continue;
    let score = 0;
    if (item.match === "exact") {
      const base = (parseUrl(raw)?.origin || "") + (parseUrl(raw)?.pathname || "");
      const here = (parseUrl(page.href)?.origin || "") + (parseUrl(page.href)?.pathname || "");
      score = here.startsWith(base) ? 4 : 0;
    } else if (item.match === "host") {
      score = s.host === page.host && s.port === page.port ? 3 : 0;
    } else if (s.host === page.host) score = 3;
    else if (s.domain === page.domain) score = 2;
    else if (EQUIV.has(s.domain) && EQUIV.get(s.domain) === EQUIV.get(page.domain)) score = 1;
    // an https login is never offered on its http copy on its own (the content script asks first, see insecure)
    best = Math.max(best, score);
  }
  return best;
}

/** The item was saved for https and this page is plain http: offer it, but never fill it on its own. */
export function insecureFor(item: Pick<Item, "urls">, page: Site): boolean {
  return page.scheme === "http" && !LOCAL.test(page.host) && item.urls.some((u) => siteOf(u)?.scheme === "https");
}

// ---------- which account ----------

/** An account name in one comparable form: lowercase; Gmail ignores dots, "+tags" and googlemail.com. */
export function normUser(raw: string): string {
  const s = String(raw || "").trim().toLowerCase();
  const m = /^([^@\s]+)@(gmail\.com|googlemail\.com)$/.exec(s);
  if (m) return `${m[1].split("+")[0].replace(/\./g, "")}@gmail.com`;
  return s;
}

/** Does a saved username stand for this account name seen on a page? ("john" saved, "john@gmail.com" shown = yes). */
export function sameUser(saved: string, seen: string): boolean {
  const a = normUser(saved);
  const b = normUser(seen);
  if (!a || !b) return false;
  if (a === b) return true;
  // one side without a domain: compare with the other's part before @ (Google accepts "john" for john@gmail.com)
  if (a.includes("@") === b.includes("@")) return false;
  // only for Gmail (Google signs in "john" as john@gmail.com); "john" saved is not john@workspace.com
  const [name, email] = a.includes("@") ? [b, a] : [a, b];
  if (!email.endsWith("@gmail.com")) return false;
  const local = email.slice(0, email.indexOf("@"));
  return name === local || name.split("+")[0].replace(/\./g, "") === local;
}

export interface Candidate {
  id: string;
  username: string;
  score: number; // matchScore
  lastUsed: number;
}

/** What the content script found on the page. */
export type Step = "password" | "username" | "both" | "totp";

export interface StepContext {
  step: Step;
  /** Account names this page shows next to the form (Google's "john@gmail.com" chip, a read-only or hidden username). */
  hints: string[];
  /** What is already typed in the username field of this form. */
  typed: string;
  /** The account picked or typed on the step before, in this tab, on this site. */
  session?: { itemId?: string; username: string; at: number } | null;
  now: number;
}

export type Decision =
  | { fill: string; why: "typed" | "page" | "previous step" | "only one" }
  | { ask: string[]; why: string; seen?: string }
  | { none: string };

/** A pick on the step before counts for this long. */
export const SESSION_MS = 15 * 60_000;

const order = (list: Candidate[]) => [...list].sort((a, b) => b.score - a.score || b.lastUsed - a.lastUsed || a.username.localeCompare(b.username));

/** Among items that all share one account name: the one to fill, or several to ask between (same name, other passwords). */
function oneOf(list: Candidate[], preferId?: string): Candidate[] {
  if (preferId) {
    const p = list.find((c) => c.id === preferId);
    if (p) return [p];
  }
  const best = order(list);
  // the same site beats an equivalent one; within the best score, 2+ items = duplicates to choose from
  return best.filter((c) => c.score === best[0].score);
}

/** Which login to fill on this step of a login, or whom to ask. */
export function decide(all: Candidate[], ctx: StepContext): Decision {
  const cands = all.filter((c) => c.score > 0);
  if (!cands.length) return { none: "No saved login for this site." };
  const ranked = order(cands);
  const by = (name: string) => {
    const exact = cands.filter((c) => normUser(c.username) === normUser(name));
    return exact.length ? exact : cands.filter((c) => sameUser(c.username, name));
  };
  const session = ctx.session && ctx.now - ctx.session.at <= SESSION_MS ? ctx.session : null;

  if (ctx.step === "totp") {
    const s = session ? by(session.username) : [];
    const pick = session?.itemId ? cands.find((c) => c.id === session.itemId) : s.length === 1 ? s[0] : null;
    return pick ? { fill: pick.id, why: "previous step" } : { ask: ranked.map((c) => c.id), why: "Which account is this code for?" };
  }

  const typed = ctx.typed.trim();
  if (typed) {
    const m = by(typed);
    if (ctx.step === "username") return { ask: ranked.map((c) => c.id), why: "Which account?" }; // the list filters by the typing
    if (!m.length) return { ask: ranked.map((c) => c.id), why: `No saved password for ${typed}.`, seen: typed };
    const one = oneOf(m, session?.itemId);
    return one.length === 1 ? { fill: one[0].id, why: "typed" } : { ask: one.map((c) => c.id), why: `${one.length} saved passwords for ${typed}.` };
  }

  if (ctx.step === "password") {
    // 1. the page says who is signing in (Google, Microsoft, Apple show the email on the password screen)
    const seen = [...new Set(ctx.hints.map((h) => h.trim()).filter(Boolean))];
    const hit = seen.map((h) => ({ h, m: by(h) })).filter((x) => x.m.length);
    const names = new Set(hit.map((x) => normUser(x.m[0].username)));
    if (names.size === 1) {
      const one = oneOf(hit[0].m, session?.itemId);
      return one.length === 1 ? { fill: one[0].id, why: "page" } : { ask: one.map((c) => c.id), why: `${one.length} saved passwords for ${hit[0].h}.` };
    }
    // several accounts named on the page: the step before decides between them, else ask
    if (names.size > 1) {
      const pool = hit.flatMap((x) => x.m);
      const s = session ? pool.filter((c) => (session.itemId ? c.id === session.itemId : sameUser(c.username, session.username))) : [];
      if (s.length === 1) return { fill: s[0].id, why: "previous step" };
      return { ask: order(pool).map((c) => c.id), why: "Which account is signing in?" };
    }
    // 2. the page names an account we have no password for: never fill another one (not even the step before's pick:
    //    the page is the truth, e.g. "Use another account" was pressed after our pick)
    if (seen.length) return { ask: ranked.map((c) => c.id), why: `No saved password for ${seen[0]}.`, seen: seen[0] };
    // 3. the step before, in this tab
    if (session) {
      const m = by(session.username);
      const one = m.length ? oneOf(m, session.itemId) : [];
      if (one.length === 1) return { fill: one[0].id, why: "previous step" };
      if (one.length > 1) return { ask: one.map((c) => c.id), why: `${one.length} saved passwords for ${session.username}.` };
    }
    // 4. only one login for this site
    if (cands.length === 1 || oneOf(ranked).length === 1 && new Set(cands.map((c) => normUser(c.username))).size === 1) return { fill: ranked[0].id, why: "only one" };
    return { ask: ranked.map((c) => c.id), why: "Which account?" };
  }

  // the username step (email first) or a form with both fields
  if (cands.length === 1) return { fill: ranked[0].id, why: "only one" };
  return { ask: ranked.map((c) => c.id), why: "Which account?" };
}
