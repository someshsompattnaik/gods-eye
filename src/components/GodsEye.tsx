"use client";

import { useEffect, useId, useState } from "react";
import { motion, useMotionValue, useReducedMotion, useSpring } from "motion/react";
import { cn } from "@/lib/utils";

export type GodsEyeVariant =
  | "hero"
  | "small"
  | "loader"
  | "watermark"
  | "closed"
  | "glitch";

const IRIS_FIBERS = Array.from({ length: 48 }, (_, i) => {
  const angle = (i / 48) * Math.PI * 2;
  const rInner = 46;
  const rOuter = i % 3 === 0 ? 112 : i % 2 === 0 ? 104 : 96;
  return {
    x1: (200 + Math.cos(angle) * rInner).toFixed(1),
    y1: (200 + Math.sin(angle) * rInner).toFixed(1),
    x2: (200 + Math.cos(angle) * rOuter).toFixed(1),
    y2: (200 + Math.sin(angle) * rOuter).toFixed(1),
    major: i % 4 === 0,
  };
});

const OUTER_TICKS = Array.from({ length: 72 }, (_, i) => {
  const angle = (i / 72) * Math.PI * 2;
  const r1 = i % 6 === 0 ? 174 : 181;
  const r2 = 188;
  return {
    x1: (200 + Math.cos(angle) * r1).toFixed(1),
    y1: (200 + Math.sin(angle) * r1).toFixed(1),
    x2: (200 + Math.cos(angle) * r2).toFixed(1),
    y2: (200 + Math.sin(angle) * r2).toFixed(1),
    major: i % 6 === 0,
  };
});

export function GodsEye({
  variant = "hero",
  size,
  className = "",
  irisContract = false,
  pulseTrigger = 0,
}: {
  variant?: GodsEyeVariant;
  size?: number;
  className?: string;
  irisContract?: boolean;
  pulseTrigger?: number;
}) {
  const uid = useId().replace(/:/g, "");
  const prefersReduced = useReducedMotion();
  const [blinking, setBlinking] = useState(false);

  const targetX = useMotionValue(0);
  const targetY = useMotionValue(0);
  const gazeX = useSpring(targetX, { stiffness: 120, damping: 20 });
  const gazeY = useSpring(targetY, { stiffness: 120, damping: 20 });

  // Mouse cursor parallax tracking on interactive hero/loader/glitch variants
  useEffect(() => {
    if (prefersReduced || variant === "small" || variant === "watermark" || variant === "closed") {
      return;
    }
    const handleMove = (e: PointerEvent) => {
      if (e.pointerType === "touch") return;
      const nx = (e.clientX / window.innerWidth - 0.5) * 2;
      const ny = (e.clientY / window.innerHeight - 0.5) * 2;
      targetX.set(nx * 10);
      targetY.set(ny * 8);
    };
    window.addEventListener("pointermove", handleMove, { passive: true });
    return () => window.removeEventListener("pointermove", handleMove);
  }, [prefersReduced, variant, targetX, targetY]);

  // Periodic natural orbital blink/pulse
  useEffect(() => {
    if (prefersReduced || variant !== "hero") return;
    const interval = window.setInterval(() => {
      setBlinking(true);
      window.setTimeout(() => setBlinking(false), 180);
    }, 6800);
    return () => window.clearInterval(interval);
  }, [prefersReduced, variant]);

  const isGlitch = variant === "glitch";
  const isClosed = variant === "closed";
  const isSmall = variant === "small";
  const primaryHex = isGlitch ? "#FF3B5C" : "#22D3EE";
  const secondaryHex = isGlitch ? "#FF8A3D" : "#1E90FF";
  const iceHex = isGlitch ? "#FDA4AF" : "#7DD3FC";

  const sizeClass =
    variant === "hero"
      ? "w-[290px] h-[290px] sm:w-[410px] sm:h-[410px] lg:w-[540px] lg:h-[540px]"
      : variant === "small"
      ? "w-8 h-8"
      : variant === "loader"
      ? "w-20 h-20"
      : variant === "watermark"
      ? "w-[460px] h-[460px] opacity-15 pointer-events-none"
      : variant === "closed"
      ? "w-24 h-24 opacity-70"
      : "w-44 h-44";

  const inlineStyle = size ? { width: size, height: size } : undefined;

  return (
    <div
      style={inlineStyle}
      className={cn(
        "relative select-none flex items-center justify-center",
        sizeClass,
        isGlitch && "animate-glitch-shake",
        className
      )}
      aria-label="GOD'S Eye Optical Telemetry"
    >
      {/* Ambient Radial Lens Flare */}
      {!isSmall && !isClosed && (
        <div
          aria-hidden
          className="pointer-events-none absolute inset-[8%] rounded-full blur-3xl transition-colors duration-500"
          style={{
            background: isGlitch
              ? "radial-gradient(circle, rgba(255,59,92,0.28) 0%, rgba(255,138,61,0.08) 45%, transparent 72%)"
              : "radial-gradient(circle, rgba(30,144,255,0.34) 0%, rgba(34,211,238,0.12) 45%, transparent 72%)",
          }}
        />
      )}

      {/* 3D Tilted Orbital Satellites (Hero & Watermark) */}
      {(variant === "hero" || variant === "watermark") && !prefersReduced && (
        <div
          aria-hidden
          className="pointer-events-none absolute inset-[-6%] flex items-center justify-center"
          style={{ perspective: "900px" }}
        >
          <div
            className="w-full h-full rounded-full border border-sky-400/25 animate-spin-slow"
            style={{
              transform: "rotateX(72deg) rotateY(-14deg)",
              boxShadow: "0 0 28px rgba(30,144,255,0.16)",
            }}
          >
            <span className="absolute -top-1.5 left-1/2 h-3 w-3 -translate-x-1/2 rounded-full bg-cyan-300 shadow-[0_0_14px_#22D3EE]" />
            <span className="absolute -bottom-1.5 left-1/2 h-2.5 w-2.5 -translate-x-1/2 rounded-full bg-blue-400 shadow-[0_0_12px_#1E90FF]" />
          </div>
        </div>
      )}

      <svg
        viewBox="0 0 400 400"
        className="relative z-10 w-full h-full overflow-visible"
        fill="none"
      >
        <defs>
          <radialGradient id={`${uid}-iris`} cx="50%" cy="50%" r="50%">
            <stop offset="0%" stopColor="#020611" />
            <stop offset="48%" stopColor={isGlitch ? "#3b0a18" : "#071e46"} />
            <stop offset="82%" stopColor={secondaryHex} stopOpacity="0.65" />
            <stop offset="100%" stopColor={primaryHex} stopOpacity="0.95" />
          </radialGradient>
          <linearGradient id={`${uid}-sweep`} x1="0%" y1="0%" x2="100%" y2="100%">
            <stop offset="0%" stopColor={primaryHex} stopOpacity="0.55" />
            <stop offset="45%" stopColor={primaryHex} stopOpacity="0" />
          </linearGradient>
          <clipPath id={`${uid}-irisClip`}>
            <circle cx="200" cy="200" r="114" />
          </clipPath>
        </defs>

        {/* Outer Rotating HUD Tick Ring */}
        <g
          className={
            isClosed ? undefined : variant === "loader" ? "animate-spin-reverse" : "animate-spin-slow"
          }
          style={{ transformOrigin: "200px 200px" }}
        >
          <circle
            cx="200"
            cy="200"
            r="188"
            stroke={secondaryHex}
            strokeOpacity={isSmall ? "0.7" : "0.42"}
            strokeWidth={isSmall ? "4" : "1.4"}
            strokeDasharray={isSmall ? "36 16 14 12" : "18 10 4 10"}
          />
          {!isSmall &&
            OUTER_TICKS.map((t, idx) => (
              <line
                key={idx}
                x1={t.x1}
                y1={t.y1}
                x2={t.x2}
                y2={t.y2}
                stroke={t.major ? primaryHex : secondaryHex}
                strokeOpacity={t.major ? "0.85" : "0.35"}
                strokeWidth={t.major ? "2" : "1"}
              />
            ))}
          {!isSmall && (
            <>
              <circle cx="200" cy="12" r="4" fill={primaryHex} />
              <circle cx="200" cy="388" r="3.5" fill={iceHex} />
            </>
          )}
        </g>

        {/* Counter-Rotating Segmented Arc Ring */}
        <g
          className={isClosed ? undefined : "animate-spin-reverse"}
          style={{ transformOrigin: "200px 200px" }}
        >
          <circle
            cx="200"
            cy="200"
            r="156"
            stroke={primaryHex}
            strokeOpacity="0.65"
            strokeWidth={isSmall ? "3" : "2.2"}
            strokeDasharray="95 38 42 52"
          />
          <circle
            cx="200"
            cy="200"
            r="136"
            stroke={iceHex}
            strokeOpacity="0.35"
            strokeWidth="1.2"
            strokeDasharray="6 8"
          />
          {!isSmall && (
            <>
              <circle cx="44" cy="200" r="3.5" fill={primaryHex} />
              <circle cx="356" cy="200" r="3.5" fill={primaryHex} />
            </>
          )}
        </g>

        {/* Eye Outer Almond Frame (Sclera Telemetry Shell) */}
        <path
          d="M 48 200 Q 200 74 352 200 Q 200 326 48 200 Z"
          fill="#020611"
          fillOpacity="0.88"
          stroke={primaryHex}
          strokeOpacity="0.55"
          strokeWidth={isSmall ? "4" : "1.6"}
        />

        {isClosed ? (
          /* Dormant closed eye slit */
          <g>
            <path
              d="M 78 200 Q 200 218 322 200"
              stroke={primaryHex}
              strokeWidth="3"
              strokeLinecap="round"
            />
            <circle cx="200" cy="208" r="4" fill={secondaryHex} />
          </g>
        ) : (
          /* Interactive Parallax Eye Core */
          <motion.g
            style={{
              x: gazeX,
              y: gazeY,
              transformOrigin: "200px 200px",
              scaleY: blinking ? 0.08 : 1,
            }}
            transition={{ duration: 0.12 }}
          >
            {/* Main Iris Gradient */}
            <circle
              cx="200"
              cy="200"
              r="114"
              fill={`url(#${uid}-iris)`}
              stroke={primaryHex}
              strokeWidth={isSmall ? "5" : "2.4"}
            />

            {/* Radiating Light Fibers */}
            {!isSmall && (
              <g clipPath={`url(#${uid}-irisClip)`}>
                {IRIS_FIBERS.map((f, idx) => (
                  <line
                    key={idx}
                    x1={f.x1}
                    y1={f.y1}
                    x2={f.x2}
                    y2={f.y2}
                    stroke={f.major ? primaryHex : iceHex}
                    strokeOpacity={f.major ? "0.52" : "0.22"}
                    strokeWidth={f.major ? "1.6" : "0.85"}
                  />
                ))}

                {/* Holographic Earth Globe Reflection Inside Iris */}
                <g opacity="0.55">
                  <ellipse
                    cx="200"
                    cy="200"
                    rx="72"
                    ry="72"
                    stroke={primaryHex}
                    strokeOpacity="0.35"
                    strokeWidth="1"
                  />
                  <ellipse
                    cx="200"
                    cy="200"
                    rx="36"
                    ry="72"
                    stroke={primaryHex}
                    strokeOpacity="0.3"
                    strokeWidth="1"
                  />
                  <ellipse
                    cx="200"
                    cy="200"
                    rx="72"
                    ry="28"
                    stroke={primaryHex}
                    strokeOpacity="0.3"
                    strokeWidth="1"
                  />
                  {/* Global Threat Nodes + Curved Arcs Inside Pupil */}
                  <path
                    d="M 155 182 Q 200 148 242 184"
                    stroke={iceHex}
                    strokeWidth="1.2"
                    strokeDasharray="3 3"
                  />
                  <path
                    d="M 164 218 Q 200 248 238 206"
                    stroke={primaryHex}
                    strokeWidth="1.2"
                  />
                  <circle cx="155" cy="182" r="3" fill={iceHex} />
                  <circle cx="242" cy="184" r="3" fill={primaryHex} />
                  <circle cx="164" cy="218" r="2.5" fill={primaryHex} />
                  <circle cx="238" cy="206" r="2.5" fill={iceHex} />
                </g>
              </g>
            )}

            {/* Vertical Dilating Slit Pupil */}
            <motion.ellipse
              cx="200"
              cy="200"
              rx={irisContract ? 8 : isSmall ? 18 : 16}
              ry={irisContract ? 68 : isSmall ? 46 : 56}
              animate={
                prefersReduced
                  ? undefined
                  : irisContract
                  ? { rx: 7, ry: 72 }
                  : {
                      rx: [15, 22, 14, 15],
                      ry: [56, 58, 54, 56],
                    }
              }
              transition={
                irisContract
                  ? { duration: 0.25 }
                  : { duration: 5.5, repeat: Infinity, ease: "easeInOut" }
              }
              fill="#000000"
              stroke={primaryHex}
              strokeWidth={isSmall ? "3" : "1.8"}
            />

            {/* Specular Lens Flare Highlight */}
            <circle cx="176" cy="172" r={isSmall ? "10" : "8"} fill="#FFFFFF" fillOpacity="0.82" />
            {!isSmall && (
              <circle cx="222" cy="224" r="3.5" fill={iceHex} fillOpacity="0.55" />
            )}

            {/* Sweeping Radar / Scan Beam Across Iris */}
            {!isSmall && (
              <g
                className="animate-scan-beam"
                style={{ transformOrigin: "200px 200px" }}
              >
                <path
                  d="M 200 200 L 200 86 A 114 114 0 0 1 298 144 Z"
                  fill={`url(#${uid}-sweep)`}
                />
                <line
                  x1="200"
                  y1="200"
                  x2="200"
                  y2="86"
                  stroke={iceHex}
                  strokeOpacity="0.7"
                  strokeWidth="1.5"
                />
              </g>
            )}
          </motion.g>
        )}

        {/* Glitch Cracks Overlay */}
        {isGlitch && (
          <g stroke="#FF3B5C" strokeWidth="2" strokeOpacity="0.9">
            <path d="M 118 140 L 168 175 L 154 205 L 190 220" />
            <path d="M 272 150 L 232 188 L 256 228" />
          </g>
        )}
      </svg>

      {/* Pulse ring trigger when data updates */}
      {pulseTrigger > 0 && !prefersReduced && (
        <motion.span
          key={pulseTrigger}
          initial={{ scale: 0.75, opacity: 0.7 }}
          animate={{ scale: 1.18, opacity: 0 }}
          transition={{ duration: 0.65, ease: "easeOut" }}
          className="pointer-events-none absolute inset-0 rounded-full border-2 border-cyan-400"
        />
      )}
    </div>
  );
}
