"use client";

import { useEffect, useRef } from "react";

interface Point3D {
  x: number;
  y: number;
  z: number;
}

interface Star {
  x: number;
  y: number;
  z: number;
  size: number;
}

export function SciFiGlobeCanvas() {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;

    let animId = 0;
    let width = 0;
    let height = 0;
    let mouseX = 0;
    let mouseY = 0;

    // Subtle 3D wireframe sphere lattice
    const globePoints: Point3D[] = [];
    const total = 180;
    const goldenAngle = Math.PI * (3 - Math.sqrt(5));
    for (let i = 0; i < total; i++) {
      const y = 1 - (i / (total - 1)) * 2;
      const radiusAtY = Math.sqrt(1 - y * y);
      const theta = goldenAngle * i;
      globePoints.push({
        x: Math.cos(theta) * radiusAtY,
        y,
        z: Math.sin(theta) * radiusAtY,
      });
    }

    const stars: Star[] = Array.from({ length: 120 }, () => ({
      x: (Math.random() - 0.5) * 2,
      y: (Math.random() - 0.5) * 2,
      z: Math.random(),
      size: Math.random() * 1.4 + 0.3,
    }));

    function resize() {
      if (!canvas) return;
      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      width = window.innerWidth;
      height = window.innerHeight;
      canvas.width = Math.floor(width * dpr);
      canvas.height = Math.floor(height * dpr);
      ctx?.setTransform(dpr, 0, 0, dpr, 0, 0);
    }

    function onPointerMove(e: PointerEvent) {
      mouseX = (e.clientX / Math.max(1, window.innerWidth) - 0.5) * 2;
      mouseY = (e.clientY / Math.max(1, window.innerHeight) - 0.5) * 2;
    }

    resize();
    window.addEventListener("resize", resize);
    window.addEventListener("pointermove", onPointerMove);

    let angleY = 0;
    let angleX = 0.22;

    function project(
      p: Point3D,
      r: number,
      cx: number,
      cy: number,
      cosY: number,
      sinY: number,
      cosX: number,
      sinX: number
    ) {
      const x1 = p.x * cosY - p.z * sinY;
      const z1 = p.x * sinY + p.z * cosY;
      const y2 = p.y * cosX - z1 * sinX;
      const z2 = p.y * sinX + z1 * cosX;

      const perspective = 3.4 / (3.4 - z2);
      return {
        sx: cx + x1 * r * perspective,
        sy: cy + y2 * r * perspective,
        z: z2,
      };
    }

    function draw(time: number) {
      if (!ctx) return;
      const t = time * 0.001;
      ctx.clearRect(0, 0, width, height);

      // Deep space ambient stars
      for (const s of stars) {
        const px = ((s.x + mouseX * 0.04 * s.z + 1) * 0.5) * width;
        const py = ((s.y + mouseY * 0.04 * s.z + 1) * 0.5) * height;
        const alpha = 0.08 + 0.22 * s.z;
        ctx.fillStyle = `rgba(148, 163, 184, ${alpha})`;
        ctx.beginPath();
        ctx.arc(px, py, s.size, 0, Math.PI * 2);
        ctx.fill();
      }

      const cx = width * 0.5;
      const cy = height * 0.52;
      const radius = Math.min(width, height) * 0.36;

      angleY += 0.0018 + mouseX * 0.0008;
      const targetX = 0.22 + mouseY * 0.16;
      angleX += (targetX - angleX) * 0.03;

      const cosY = Math.cos(angleY);
      const sinY = Math.sin(angleY);
      const cosX = Math.cos(angleX);
      const sinX = Math.sin(angleX);

      // Subtle orbital rings
      ctx.save();
      ctx.translate(cx, cy);
      ctx.rotate(t * 0.06);
      ctx.strokeStyle = "rgba(56, 189, 248, 0.10)";
      ctx.lineWidth = 1;
      ctx.beginPath();
      ctx.ellipse(0, 0, radius * 1.32, radius * 0.42, 0.28, 0, Math.PI * 2);
      ctx.stroke();

      ctx.strokeStyle = "rgba(129, 140, 248, 0.10)";
      ctx.beginPath();
      ctx.ellipse(0, 0, radius * 1.46, radius * 0.48, -0.45, 0, Math.PI * 2);
      ctx.stroke();
      ctx.restore();

      const projected = globePoints.map((p) =>
        project(p, radius, cx, cy, cosY, sinY, cosX, sinX)
      );

      // Subtle 3D wireframe lattice
      ctx.lineWidth = 0.6;
      for (let i = 0; i < projected.length; i++) {
        const a = projected[i];
        if (a.z < -0.2) continue;
        for (let j = i + 1; j < projected.length; j += 3) {
          const b = projected[j];
          if (b.z < -0.2) continue;
          const dx = a.sx - b.sx;
          const dy = a.sy - b.sy;
          const distSq = dx * dx + dy * dy;
          const maxDist = radius * 0.36;
          if (distSq < maxDist * maxDist) {
            const alpha = (1 - Math.sqrt(distSq) / maxDist) * 0.14 * ((a.z + 1) * 0.5);
            ctx.strokeStyle = `rgba(56, 189, 248, ${alpha})`;
            ctx.beginPath();
            ctx.moveTo(a.sx, a.sy);
            ctx.lineTo(b.sx, b.sy);
            ctx.stroke();
          }
        }
      }

      for (const p of projected) {
        const alpha = Math.max(0.05, Math.min(0.45, (p.z + 1.0) * 0.24));
        ctx.fillStyle = `rgba(125, 211, 252, ${alpha})`;
        ctx.beginPath();
        ctx.arc(p.sx, p.sy, p.z > 0 ? 1.5 : 1.0, 0, Math.PI * 2);
        ctx.fill();
      }

      animId = requestAnimationFrame(draw);
    }

    animId = requestAnimationFrame(draw);

    return () => {
      cancelAnimationFrame(animId);
      window.removeEventListener("resize", resize);
      window.removeEventListener("pointermove", onPointerMove);
    };
  }, []);

  return (
    <canvas
      ref={canvasRef}
      className="fixed inset-0 h-full w-full pointer-events-none"
      aria-hidden="true"
    />
  );
}
