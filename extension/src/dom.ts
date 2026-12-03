// Tiny DOM helper for the extension pages (no innerHTML with data: every text goes in as text).
export function h(tag: string, props: Record<string, unknown> = {}, ...kids: (Node | string | null | false | undefined)[]): HTMLElement {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (v === undefined || v === null || v === false) continue;
    if (k.startsWith("on") && typeof v === "function") el.addEventListener(k.slice(2).toLowerCase(), v as EventListener);
    else if (k === "class") el.className = String(v);
    else if (k in el && typeof v !== "string") (el as unknown as Record<string, unknown>)[k] = v;
    else el.setAttribute(k, v === true ? "" : String(v));
  }
  for (const c of kids) if (c !== null && c !== false && c !== undefined) el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  return el;
}
export const ask = <T = Record<string, unknown>>(msg: Record<string, unknown>): Promise<T & { error?: string }> =>
  new Promise((resolve) => chrome.runtime.sendMessage(msg, (r) => resolve((r ?? { error: chrome.runtime.lastError?.message || "No answer." }) as T & { error?: string })));
export const COPY_SVG = '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><rect x="9" y="9" width="12" height="12" rx="1"/><path d="M5 15V4a1 1 0 0 1 1-1h11"/></svg>';
export function iconButton(svg: string, label: string, onClick: (e: MouseEvent) => void): HTMLElement {
  const b = h("button", { class: "icon-btn", type: "button", title: label, "aria-label": label, onclick: onClick });
  b.innerHTML = svg; // a constant, never data
  return b;
}
export const letter = (s: string) => (s.replace(/^https?:\/\//, "").trim()[0] || "?").toUpperCase();
export const USER_SVG = '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><circle cx="12" cy="8" r="4"/><path d="M4 21v-1a8 8 0 0 1 16 0v1"/></svg>';
export const TRASH_SVG = '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M4 7h16M9 7V4h6v3M6 7l1 13h10l1-13M10 11v6M14 11v6"/></svg>';
export const KEY_SVG = '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="square"><circle cx="8" cy="15" r="4.5"/><path d="M11.2 11.8L20 3M16.5 6.5l2.5 2.5M14 9l2 2"/></svg>';

// A click counts only when this frame has been really visible (not covered, not see-through) for half a second:
// IntersectionObserver v2 checks it from inside the frame, so the page can't fake it.
let visibleSince = 0;
let ioSupported = false;
try {
  const io = new IntersectionObserver(
    (list) => {
      for (const e of list) {
        const v = (e as IntersectionObserverEntry & { isVisible?: boolean }).isVisible;
        if (v === undefined) continue;
        ioSupported = true;
        visibleSince = v ? visibleSince || Date.now() : 0;
      }
    },
    { threshold: [1.0], trackVisibility: true, delay: 100 } as IntersectionObserverInit,
  );
  io.observe(document.documentElement);
} catch {
  /* no v2: the content script's own check still runs */
}
const loadedAt = Date.now();
export function reallyShowing(): boolean {
  if (Date.now() - loadedAt < 450) return false;
  return !ioSupported || (visibleSince > 0 && Date.now() - visibleSince >= 400);
}
