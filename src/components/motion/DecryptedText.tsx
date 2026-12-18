"use client";

import { useEffect, useRef, useState } from "react";
import { useReducedMotion } from "motion/react";

const GLYPHS = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789#$%&*+/<>";

export function DecryptedText({
  text,
  className = "",
  speedMs = 34,
  replayOnHover = true,
}: {
  text: string;
  className?: string;
  speedMs?: number;
  replayOnHover?: boolean;
}) {
  const prefersReduced = useReducedMotion();
  const [display, setDisplay] = useState(text);
  const timerRef = useRef<number | null>(null);

  const runDecrypt = () => {
    if (prefersReduced) {
      setDisplay(text);
      return;
    }
    if (timerRef.current !== null) {
      window.clearInterval(timerRef.current);
    }
    let step = 0;
    const totalSteps = Math.max(text.length * 2, 12);
    timerRef.current = window.setInterval(() => {
      step += 1;
      const lockedCount = Math.floor((step / totalSteps) * text.length);
      const next = text
        .split("")
        .map((ch, idx) => {
          if (ch === " " || ch === "'" || idx < lockedCount) return ch;
          return GLYPHS[(idx * 7 + step * 3) % GLYPHS.length];
        })
        .join("");
      setDisplay(next);
      if (step >= totalSteps) {
        if (timerRef.current !== null) {
          window.clearInterval(timerRef.current);
          timerRef.current = null;
        }
        setDisplay(text);
      }
    }, speedMs);
  };

  useEffect(() => {
    if (prefersReduced) return;
    const startId = window.setTimeout(runDecrypt, 80);
    return () => {
      window.clearTimeout(startId);
      if (timerRef.current !== null) {
        window.clearInterval(timerRef.current);
      }
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [text, prefersReduced]);

  return (
    <span
      onMouseEnter={replayOnHover ? runDecrypt : undefined}
      className={className}
      aria-label={text}
    >
      {display}
    </span>
  );
}
