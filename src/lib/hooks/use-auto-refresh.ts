"use client";

import { useEffect, useRef } from "react";

/**
 * Periodically invokes `callback` (default: every 60s) while the browser tab is visible,
 * and triggers an immediate catch-up refresh when returning to a stale tab.
 */
export function useAutoRefresh(
  callback: () => void | Promise<void>,
  intervalMs = 60_000,
  enabled = true
) {
  const cbRef = useRef(callback);
  const lastRunRef = useRef<number>(0);

  useEffect(() => {
    cbRef.current = callback;
  }, [callback]);

  useEffect(() => {
    if (!enabled) return;
    lastRunRef.current = Date.now();

    const trigger = () => {
      if (typeof document !== "undefined" && document.visibilityState !== "visible") {
        return;
      }
      lastRunRef.current = Date.now();
      void cbRef.current();
    };

    const timer = window.setInterval(trigger, intervalMs);

    const onVisibility = () => {
      if (
        document.visibilityState === "visible" &&
        Date.now() - lastRunRef.current >= intervalMs
      ) {
        trigger();
      }
    };

    document.addEventListener("visibilitychange", onVisibility);
    return () => {
      window.clearInterval(timer);
      document.removeEventListener("visibilitychange", onVisibility);
    };
  }, [intervalMs, enabled]);
}
