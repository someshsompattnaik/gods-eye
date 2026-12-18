"use client";

import { useEffect, useRef } from "react";

interface Star {
  x: number;
  y: number;
  r: number;
  vx: number;
  vy: number;
  baseAlpha: number;
  pulseSpeed: number;
  phase: number;
  tint: string;
  beacon: boolean;
}

interface Meteor {
  x: number;
  y: number;
  vx: number;
  vy: number;
  len: number;
  alpha: number;
  life: number;
  maxLife: number;
}

export function SpaceStarfield() {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;

    const prefersReduced =
      typeof window !== "undefined" &&
      window.matchMedia("(prefers-reduced-motion: reduce)").matches;

    let width = 0;
    let height = 0;
    let dpr = 1;
    let stars: Star[] = [];
    const meteors: Meteor[] = [];
    let nextMeteorAt = performance.now() + 2600;

    const buildStars = (w: number, h: number) => {
      const count = Math.min(320, Math.max(150, Math.floor((w * h) / 4600)));
      const tints = ["#FFFFFF", "#E0F2FE", "#BAE6FD", "#7DD3FC", "#38BDF8"];
      stars = Array.from({ length: count }, () => {
        const depth = 0.25 + Math.random() * 0.95; // parallax speed & size
        const beacon = Math.random() < 0.085;
        return {
          x: Math.random() * w,
          y: Math.random() * h,
          r: beacon ? 1.5 + Math.random() * 0.9 : 0.45 + depth * 0.95,
          vx: -(6 + depth * 14), // slow smooth drift across space
          vy: -(1.5 + depth * 4.5),
          baseAlpha: beacon ? 0.8 + Math.random() * 0.2 : 0.28 + depth * 0.58,
          pulseSpeed: 0.9 + Math.random() * 2.2,
          phase: Math.random() * Math.PI * 2,
          tint: tints[Math.floor(Math.random() * tints.length)],
          beacon,
        };
      });
    };

    const resize = () => {
      width = Math.max(1, window.innerWidth);
      height = Math.max(1, window.innerHeight);
      dpr = Math.min(2, window.devicePixelRatio || 1);
      canvas.width = Math.round(width * dpr);
      canvas.height = Math.round(height * dpr);
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      buildStars(width, height);
    };

    resize();
    window.addEventListener("resize", resize);

    let rafId = 0;
    let lastTime = performance.now();

    const draw = (now: number) => {
      const dt = Math.min(0.05, (now - lastTime) / 1000);
      lastTime = now;
      const t = now * 0.001;

      ctx.clearRect(0, 0, width, height);

      // Deep space background gradient
      const bg = ctx.createLinearGradient(0, 0, 0, height);
      bg.addColorStop(0, "#000105");
      bg.addColorStop(0.55, "#010614");
      bg.addColorStop(1, "#02081a");
      ctx.fillStyle = bg;
      ctx.fillRect(0, 0, width, height);

      // Soft cosmic blue nebula sheen
      const nebula = ctx.createRadialGradient(
        width * 0.5,
        height * 0.68,
        40,
        width * 0.5,
        height * 0.68,
        Math.max(width, height) * 0.72
      );
      nebula.addColorStop(0, "rgba(14, 116, 224, 0.14)");
      nebula.addColorStop(0.45, "rgba(11, 58, 143, 0.07)");
      nebula.addColorStop(1, "rgba(0, 0, 0, 0)");
      ctx.fillStyle = nebula;
      ctx.fillRect(0, 0, width, height);

      // Moving & illuminating stars
      for (let i = 0; i < stars.length; i++) {
        const s = stars[i];
        if (!prefersReduced) {
          s.x += s.vx * dt;
          s.y += s.vy * dt;
          if (s.x < -12) s.x = width + 12;
          if (s.y < -12) s.y = height + 12;
        }

        const pulse = prefersReduced
          ? 1
          : 0.52 + 0.48 * Math.sin(t * s.pulseSpeed + s.phase);
        const alpha = Math.min(1, s.baseAlpha * pulse);

        // Luminous halo around brighter stars
        if (s.beacon || s.r > 1.15) {
          const haloR = s.beacon ? s.r * 6.5 : s.r * 3.6;
          const halo = ctx.createRadialGradient(s.x, s.y, 0, s.x, s.y, haloR);
          halo.addColorStop(0, `rgba(224, 247, 255, ${alpha * 0.85})`);
          halo.addColorStop(0.35, `rgba(56, 189, 248, ${alpha * 0.35})`);
          halo.addColorStop(1, "rgba(30, 144, 255, 0)");
          ctx.fillStyle = halo;
          ctx.beginPath();
          ctx.arc(s.x, s.y, haloR, 0, Math.PI * 2);
          ctx.fill();
        }

        // Crisp star core
        ctx.globalAlpha = alpha;
        ctx.fillStyle = s.tint;
        ctx.beginPath();
        ctx.arc(s.x, s.y, s.r, 0, Math.PI * 2);
        ctx.fill();

        // Subtle 4-point light cross glint on bright beacon stars
        if (s.beacon && alpha > 0.55) {
          const arm = s.r * 4.2 * pulse;
          ctx.strokeStyle = `rgba(186, 230, 253, ${alpha * 0.55})`;
          ctx.lineWidth = 0.7;
          ctx.beginPath();
          ctx.moveTo(s.x - arm, s.y);
          ctx.lineTo(s.x + arm, s.y);
          ctx.moveTo(s.x, s.y - arm);
          ctx.lineTo(s.x, s.y + arm);
          ctx.stroke();
        }
      }
      ctx.globalAlpha = 1;

      // Occasional subtle illuminating shooting stars
      if (!prefersReduced) {
        if (now >= nextMeteorAt && meteors.length < 2) {
          meteors.push({
            x: width * (0.25 + Math.random() * 0.75),
            y: height * (0.04 + Math.random() * 0.32),
            vx: -(360 + Math.random() * 200),
            vy: 140 + Math.random() * 110,
            len: 90 + Math.random() * 70,
            alpha: 0.9,
            life: 0,
            maxLife: 0.9 + Math.random() * 0.5,
          });
          nextMeteorAt = now + 3500 + Math.random() * 4500;
        }

        for (let i = meteors.length - 1; i >= 0; i--) {
          const m = meteors[i];
          m.life += dt;
          if (m.life >= m.maxLife) {
            meteors.splice(i, 1);
            continue;
          }
          m.x += m.vx * dt;
          m.y += m.vy * dt;
          const progress = m.life / m.maxLife;
          const fade = Math.sin(progress * Math.PI);
          const mag = Math.hypot(m.vx, m.vy) || 1;
          const tailX = m.x - (m.vx / mag) * m.len;
          const tailY = m.y - (m.vy / mag) * m.len;

          const grad = ctx.createLinearGradient(m.x, m.y, tailX, tailY);
          grad.addColorStop(0, `rgba(224, 247, 255, ${0.9 * fade})`);
          grad.addColorStop(0.35, `rgba(56, 189, 248, ${0.5 * fade})`);
          grad.addColorStop(1, "rgba(30, 144, 255, 0)");

          ctx.strokeStyle = grad;
          ctx.lineWidth = 1.6;
          ctx.beginPath();
          ctx.moveTo(m.x, m.y);
          ctx.lineTo(tailX, tailY);
          ctx.stroke();
        }
      }

      if (!prefersReduced) {
        rafId = requestAnimationFrame(draw);
      }
    };

    rafId = requestAnimationFrame(draw);

    return () => {
      cancelAnimationFrame(rafId);
      window.removeEventListener("resize", resize);
    };
  }, []);

  return (
    <canvas
      ref={canvasRef}
      aria-hidden="true"
      className="pointer-events-none fixed inset-0 z-0 h-full w-full"
    />
  );
}
