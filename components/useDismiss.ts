"use client";

import { useEffect, useRef, type RefObject } from "react";

/**
 * The one way every dropdown, picker and inline "add" form closes: a press anywhere outside `ref`,
 * or Escape, calls `onClose`. Cancel buttons stay, they are just no longer the only way out.
 *
 * A press on a drawer's scrim closes only the dropdown: the click that follows is swallowed once, so the drawer behind
 * it stays open. A press on anything else (another button, a link) still goes through, so one click does both.
 */
export function useDismiss(ref: RefObject<HTMLElement | null>, active: boolean, onClose: () => void) {
  const close = useRef(onClose);
  close.current = onClose;
  useEffect(() => {
    if (!active) return;
    const down = (e: PointerEvent) => {
      const el = ref.current;
      const target = e.target as Node | null;
      if (!el || !target || el.contains(target)) return;
      close.current();
      if ((target as Element).closest?.(".drawer-scrim")) {
        const swallow = (ev: Event) => ev.stopPropagation();
        window.addEventListener("click", swallow, { capture: true, once: true });
        setTimeout(() => window.removeEventListener("click", swallow, { capture: true }), 600);
      }
    };
    const key = (e: KeyboardEvent) => {
      if (e.key !== "Escape") return;
      e.stopPropagation();
      close.current();
    };
    document.addEventListener("pointerdown", down);
    document.addEventListener("keydown", key, true);
    return () => {
      document.removeEventListener("pointerdown", down);
      document.removeEventListener("keydown", key, true);
    };
  }, [ref, active]);
}
