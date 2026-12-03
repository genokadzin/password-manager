"use client";

import { useCallback, useEffect, useState } from "react";

/**
 * useState that remembers the choice in this browser. The first render uses `initial` (so the server and the browser
 * agree), then the saved value is applied; a saved value `valid` refuses (a platform that no longer exists) is ignored.
 */
export function usePersisted<T>(key: string, initial: T, valid?: (v: unknown) => boolean): [T, (v: T | ((p: T) => T)) => void] {
  const [value, setValue] = useState<T>(initial);
  const name = `pm:${key}`;
  useEffect(() => {
    try {
      const raw = localStorage.getItem(name);
      if (raw === null) return;
      const v = JSON.parse(raw) as unknown;
      if (!valid || valid(v)) setValue(v as T);
    } catch {
      /* private mode or a broken value: keep the default */
    }
    // `valid` is a fixed function of the call site
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [name]);
  const set = useCallback(
    (next: T | ((p: T) => T)) =>
      setValue((prev) => {
        const v = typeof next === "function" ? (next as (p: T) => T)(prev) : next;
        try {
          localStorage.setItem(name, JSON.stringify(v));
        } catch {
          /* private mode: the choice lasts for this visit */
        }
        return v;
      }),
    [name],
  );
  return [value, set];
}

/** `valid` for a choice from a fixed list. */
export const oneOf = (list: readonly unknown[]) => (v: unknown) => list.includes(v);
