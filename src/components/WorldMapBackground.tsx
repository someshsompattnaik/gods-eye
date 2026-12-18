"use client";

import { useEffect, useRef } from "react";
import { useReducedMotion } from "motion/react";

// Simplified continent coordinate blocks [lonMin, lonMax, latMin, latMax] on equirectangular grid
const CONTINENT_BLOCKS: Array<[number, number, number, number]> = [
  // North America
  [-164, -125, 55, 70],
  [-140, -56, 40, 62],
  [-125, -75, 25, 42],
  [-112, -84, 14, 26],
  // South America
  [-80, -36, -5, 11],
  [-76, -35, -24, -4],
  [-72, -52, -40, -23],
  [-72, -64, -54, -39],
  // Europe & UK
  [-10, 40, 38, 60],
  [5, 32, 58, 70],
  // Africa
  [-17, 50, 5, 36],
  [8, 42, -16, 6],
  [14, 34, -34, -15],
  // Asia & Middle East
  [35, 142, 24, 68],
  [42, 108, 10, 26],
  [98, 128, -6, 12],
  // Australia
  [114, 153, -37, -12],
];

function isLand(lon: number, lat: number): boolean {
  for (const [x1, x2, y1, y2] of CONTINENT_BLOCKS) {
    if (lon >= x1 && lon <= x2 && lat >= y1 && lat <= y2) return true;
  }
  return false;
}

const THREAT_HUBS: Array<[number, number]> = [
  [-77, 39],  // US East
  [-122, 37], // US West
  [-46, -23], // Sao Paulo
  [0, 51],    // London
  [8.6, 50],  // Frankfurt
  [37, 55],   // Moscow
  [72.8, 19], // Mumbai
  [103.8, 1], // Singapore
  [139.7, 35],// Tokyo
  [151.2, -33],// Sydney
];

const ARC_PAIRS: Array<[number, number, string]> = [
  [0, 4, "#22D3EE"],
  [4, 6, "#1E90FF"],
  [6, 8, "#22D3EE"],
  [1, 8, "#7DD3FC"],
  [3, 2, "#1E90FF"],
  [5, 0, "#FF3B5C"],
  [7, 9, "#22D3EE"],
];

export function WorldMapBackground({
  showGridFloor = false,
  intensity = "full",
}: {
  showGridFloor?: boolean;
  intensity?: "full" | "subtle";
}) {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const prefersReduced = useReducedMotion();

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;

    let animId = 0;
    let width = 0;
    let height = 0;
    let landPoints: Array<{ nx: number; ny: number; phase: number }> = [];

    const particles = Array.from({ length: intensity === "full" ? 42 : 18 }, (_, i) => ({
      x: ((i * 97) % 100) / 100,
      y: ((i * 53) % 100) / 100,
      vx: (((i % 5) - 2) * 0.00012) || 0.00008,
      vy: (((i % 3) - 1) * 0.00008) - 0.00005,
      size: (i % 3) + 1,
    }));

    const rebuildMapPoints = () => {
      const pts: Array<{ nx: number; ny: number; phase: number }> = [];
      const lonStep = width < 640 ? 6 : 4;
      const latStep = width < 640 ? 6 : 4;
      for (let lon = -168; lon <= 168; lon += lonStep) {
        for (let lat = -58; lat <= 74; lat += latStep) {
          if (isLand(lon, lat)) {
            pts.push({
              nx: (lon + 180) / 360,
              ny: (90 - lat) / 180,
              phase: (lon * 0.13 + lat * 0.29) % (Math.PI * 2),
            });
          }
        }
      }
      landPoints = pts;
    };

    const resize = () => {
      const dpr = Math.min(window.devicePixelRatio || 1, 1.5);
      width = window.innerWidth;
      height = window.innerHeight;
      canvas.width = Math.floor(width * dpr);
      canvas.height = Math.floor(height * dpr);
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      rebuildMapPoints();
    };

    resize();
    window.addEventListener("resize", resize);

    let lastDraw = 0;
    const drawFrame = (now: number) => {
      // Throttle to ~30fps for Lighthouse efficiency
      if (now - lastDraw < 32 && lastDraw !== 0) {
        animId = window.requestAnimationFrame(drawFrame);
        return;
      }
      lastDraw = now;

      ctx.clearRect(0, 0, width, height);
      const t = now * 0.001;
      const alphaScale = intensity === "full" ? 1 : 0.45;

      // Map box centered cleanly
      const mapW = Math.min(width * 0.96, 1360);
      const mapH = mapW * 0.5;
      const offsetX = (width - mapW) / 2;
      const offsetY = Math.max(40, (height - mapH) * 0.42);

      // 1. Dotted Holographic Continents
      for (let i = 0; i < landPoints.length; i++) {
        const p = landPoints[i];
        const shimmer = prefersReduced ? 0.5 : 0.45 + 0.35 * Math.sin(t * 1.4 + p.phase);
        ctx.fillStyle = `rgba(30, 144, 255, ${(0.18 + shimmer * 0.22) * alphaScale})`;
        ctx.fillRect(offsetX + p.nx * mapW, offsetY + p.ny * mapH, 1.8, 1.8);
      }

      // 2. Animated Threat Arcs + Traveling Packets
      const toScreen = (lon: number, lat: number) => ({
        x: offsetX + ((lon + 180) / 360) * mapW,
        y: offsetY + ((90 - lat) / 180) * mapH,
      });

      for (let idx = 0; idx < ARC_PAIRS.length; idx++) {
        const [aIdx, bIdx, color] = ARC_PAIRS[idx];
        const a = toScreen(THREAT_HUBS[aIdx][0], THREAT_HUBS[aIdx][1]);
        const b = toScreen(THREAT_HUBS[bIdx][0], THREAT_HUBS[bIdx][1]);
        const cx = (a.x + b.x) / 2;
        const dist = Math.hypot(b.x - a.x, b.y - a.y);
        const cy = Math.min(a.y, b.y) - Math.min(120, dist * 0.28);

        ctx.beginPath();
        ctx.moveTo(a.x, a.y);
        ctx.quadraticCurveTo(cx, cy, b.x, b.y);
        ctx.strokeStyle =
          color === "#FF3B5C"
            ? `rgba(255, 59, 92, ${0.32 * alphaScale})`
            : `rgba(34, 211, 238, ${0.24 * alphaScale})`;
        ctx.lineWidth = 1.2;
        ctx.stroke();

        // Traveling telemetry pulse along Bezier curve
        if (!prefersReduced) {
          const u = (t * 0.28 + idx * 0.21) % 1;
          const inv = 1 - u;
          const px = inv * inv * a.x + 2 * inv * u * cx + u * u * b.x;
          const py = inv * inv * a.y + 2 * inv * u * cy + u * u * b.y;
          ctx.beginPath();
          ctx.arc(px, py, 2.3, 0, Math.PI * 2);
          ctx.fillStyle = color;
          ctx.fill();
        }
      }

      // Hub nodes
      for (const [lon, lat] of THREAT_HUBS) {
        const pt = toScreen(lon, lat);
        ctx.beginPath();
        ctx.arc(pt.x, pt.y, 2.4, 0, Math.PI * 2);
        ctx.fillStyle = `rgba(125, 211, 252, ${0.75 * alphaScale})`;
        ctx.fill();
      }

      // 3. Slow-moving 3D orbital ambient particles
      if (!prefersReduced) {
        for (const pt of particles) {
          pt.x = (pt.x + pt.vx + 1) % 1;
          pt.y = (pt.y + pt.vy + 1) % 1;
          ctx.fillStyle = `rgba(125, 211, 252, ${0.26 * alphaScale})`;
          ctx.beginPath();
          ctx.arc(pt.x * width, pt.y * height, pt.size, 0, Math.PI * 2);
          ctx.fill();
        }
      }

      if (!prefersReduced) {
        animId = window.requestAnimationFrame(drawFrame);
      }
    };

    animId = window.requestAnimationFrame(drawFrame);

    return () => {
      window.cancelAnimationFrame(animId);
      window.removeEventListener("resize", resize);
    };
  }, [intensity, prefersReduced]);

  return (
    <div aria-hidden className="pointer-events-none fixed inset-0 z-0 overflow-hidden">
      {/* Deep void radial vignette */}
      <div
        className="absolute inset-0"
        style={{
          background:
            "radial-gradient(ellipse 85% 65% at 50% 30%, rgba(11, 58, 143, 0.22) 0%, rgba(2, 6, 17, 0.94) 65%, #000000 100%)",
        }}
      />

      {/* Arching Electric-Blue Orbital Planet Horizon Rim */}
      <div
        className="absolute left-1/2 top-[-460px] h-[620px] w-[1600px] -translate-x-1/2 rounded-[50%] border-b border-cyan-400/45"
        style={{
          opacity: intensity === "full" ? 0.72 : 0.35,
          background:
            "radial-gradient(ellipse 70% 55% at 50% 100%, rgba(30, 144, 255, 0.18) 0%, rgba(34, 211, 238, 0.05) 55%, transparent 80%)",
          boxShadow: "0 18px 65px -10px rgba(30, 144, 255, 0.38)",
        }}
      />

      {/* Canvas Holographic World Map + Threat Arcs */}
      <canvas ref={canvasRef} className="absolute inset-0 h-full w-full" />

      {/* 3D Perspective Electric-Blue Grid Floor (Hero) */}
      {showGridFloor && (
        <div
          className="absolute inset-x-[-20%] bottom-[-80px] h-[340px] opacity-35"
          style={{
            maskImage: "linear-gradient(to top, black 10%, transparent 90%)",
            WebkitMaskImage: "linear-gradient(to top, black 10%, transparent 90%)",
          }}
        >
          <div className="hud-grid-floor h-full w-full" />
        </div>
      )}
    </div>
  );
}
