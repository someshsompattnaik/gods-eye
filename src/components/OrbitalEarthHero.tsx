"use client";

import { useEffect, useRef } from "react";

interface LandDot {
  lat: number;
  lon: number;
  coastal: boolean;
  cityGlow: number;
  phase: number;
}

interface CityPoint {
  lat: number;
  lon: number;
  intensity: number;
}

// Detailed geographic landmass polygons used ONLY for point-in-polygon dot sampling (never drawn as edges)
const LANDMASS_POLYGONS: Array<Array<[number, number]>> = [
  // North America
  [
    [-168, 65], [-161, 71], [-140, 70], [-128, 71], [-122, 74], [-100, 74],
    [-90, 70], [-82, 64], [-92, 60], [-82, 54], [-78, 62], [-64, 60],
    [-55, 52], [-61, 46], [-67, 45], [-71, 41], [-76, 36], [-81, 30],
    [-81, 25], [-83, 29], [-89, 30], [-97, 26], [-96, 19], [-90, 21],
    [-87, 21], [-88, 16], [-83, 14], [-83, 9], [-78, 8], [-82, 8],
    [-87, 13], [-94, 15], [-105, 20], [-110, 25], [-114, 31], [-117, 32],
    [-122, 37], [-124, 42], [-124, 49], [-131, 55], [-139, 59], [-152, 60],
    [-162, 55], [-166, 60], [-168, 65],
  ],
  // Greenland
  [
    [-56, 68], [-53, 76], [-32, 83], [-17, 81], [-20, 71], [-36, 65],
    [-44, 60], [-52, 64], [-56, 68],
  ],
  // Cuba / Hispaniola
  [[-84, 22], [-75, 20], [-74, 21], [-81, 23], [-84, 22]],
  // South America
  [
    [-78, 9], [-72, 12], [-63, 10], [-52, 4], [-49, 0], [-38, -5],
    [-35, -8], [-39, -15], [-41, -22], [-48, -26], [-53, -34], [-58, -38],
    [-64, -41], [-66, -47], [-68, -54], [-74, -53], [-75, -45], [-72, -35],
    [-71, -22], [-77, -12], [-81, -5], [-79, 2], [-78, 9],
  ],
  // UK & Ireland
  [[-6, 50], [-5, 58], [-1, 58], [1.7, 52.5], [1, 51], [-6, 50]],
  [[-10.5, 52], [-9.5, 55], [-6, 55], [-6.5, 52], [-10.5, 52]],
  // Europe (mainland + Italy + Greece)
  [
    [-9.5, 37], [-9, 43], [-2, 43.5], [-4.5, 48], [2, 51], [8, 54],
    [10, 57], [14, 54], [21, 55], [28, 60], [20, 60], [18, 65],
    [25, 69], [31, 70], [42, 68], [58, 69], [60, 55], [46, 45],
    [38, 45], [29, 41], [24, 37], [21, 39], [16, 38], [18, 40],
    [12.5, 44], [9, 44], [5, 43], [3, 42], [-2, 37], [-6, 36], [-9.5, 37],
  ],
  // Scandinavia (Norway / Sweden / Finland)
  [
    [5, 59], [5, 63], [14, 68], [25, 71], [31, 70], [28, 60],
    [21, 61], [18, 59], [12, 56], [8, 58], [5, 59],
  ],
  // Africa
  [
    [-17, 15], [-16, 23], [-10, 32], [-5, 36], [10, 37], [12, 33],
    [24, 32], [32, 31], [35, 27], [41, 15], [43, 12], [51, 12],
    [49, 5], [41, -2], [40, -11], [35, -20], [33, -26], [28, -33],
    [18, -35], [14, -23], [12, -12], [9, 4], [2, 6], [-8, 5],
    [-15, 11], [-17, 15],
  ],
  // Madagascar
  [[44, -25], [47, -25], [50, -14], [49, -12], [44, -18], [44, -25]],
  // Asia + Arabian Peninsula + India + SE Asia + Siberia
  [
    [27, 41], [36, 37], [35, 31], [40, 20], [44, 13], [54, 17],
    [59, 22], [56, 26], [49, 30], [57, 26], [66, 25], [70, 22],
    [73, 19], [77, 8], [80, 12], [86, 20], [91, 22], [96, 16],
    [98, 12], [103, 1.5], [104, 10], [109, 13], [108, 21], [117, 23],
    [122, 31], [120, 35], [122, 39], [127, 35], [129, 38], [135, 44],
    [141, 52], [144, 59], [156, 51], [162, 56], [172, 62], [178, 66],
    [155, 70], [128, 73], [104, 77], [82, 73], [68, 70], [60, 68],
    [58, 55], [48, 44], [38, 42], [27, 41],
  ],
  // Sri Lanka
  [[79.5, 9.5], [81.8, 7.5], [80.8, 6], [79.5, 8], [79.5, 9.5]],
  // Japan Archipelago
  [
    [130, 31.5], [132, 34], [136, 34.5], [140.8, 36], [141.5, 41],
    [145, 44], [141.5, 45.5], [139.5, 40], [136.5, 37], [131.5, 34.5], [130, 31.5],
  ],
  // Sumatra + Java + Borneo + Philippines
  [[95.5, 5.5], [100, 2], [105.5, -5.8], [102, -4], [95.5, 5.5]],
  [[105.5, -6], [114.5, -8.5], [114, -7], [106, -5.8], [105.5, -6]],
  [[109, -3], [117, -3.5], [118.5, 5], [115, 6.5], [109.5, 1.5], [109, -3]],
  [[120, 18.5], [122.5, 16], [126, 8], [122, 7], [120, 14], [120, 18.5]],
  // Australia + New Zealand
  [
    [114, -22], [122, -17], [130, -12], [136, -12], [138, -16], [142, -11],
    [146, -18], [153, -27], [150, -37], [141, -38], [134, -33], [125, -34],
    [115, -34], [113, -26], [114, -22],
  ],
  [[166.5, -46], [174, -41], [178, -37.5], [173, -35], [170, -42], [166.5, -46]],
];

const CITY_LIGHTS: CityPoint[] = [
  { lat: 35.7, lon: 139.7, intensity: 1.0 },
  { lat: 34.7, lon: 135.5, intensity: 0.9 },
  { lat: 37.5, lon: 127.0, intensity: 0.95 },
  { lat: 39.9, lon: 116.4, intensity: 1.0 },
  { lat: 31.2, lon: 121.5, intensity: 1.0 },
  { lat: 22.3, lon: 114.2, intensity: 0.95 },
  { lat: 13.7, lon: 100.5, intensity: 0.85 },
  { lat: 1.35, lon: 103.8, intensity: 0.95 },
  { lat: -6.2, lon: 106.8, intensity: 0.85 },
  { lat: 28.6, lon: 77.2, intensity: 1.0 },
  { lat: 19.1, lon: 72.9, intensity: 0.95 },
  { lat: 13.0, lon: 77.6, intensity: 0.85 },
  { lat: 25.2, lon: 55.3, intensity: 0.9 },
  { lat: 41.0, lon: 29.0, intensity: 0.85 },
  { lat: 55.7, lon: 37.6, intensity: 0.9 },
  { lat: 52.5, lon: 13.4, intensity: 0.9 },
  { lat: 48.9, lon: 2.35, intensity: 0.95 },
  { lat: 51.5, lon: -0.1, intensity: 1.0 },
  { lat: 30.0, lon: 31.2, intensity: 0.85 },
  { lat: -26.2, lon: 28.0, intensity: 0.75 },
  { lat: 40.7, lon: -74.0, intensity: 1.0 },
  { lat: 41.9, lon: -87.6, intensity: 0.9 },
  { lat: 34.0, lon: -118.2, intensity: 0.95 },
  { lat: 37.8, lon: -122.4, intensity: 0.85 },
  { lat: 19.4, lon: -99.1, intensity: 0.85 },
  { lat: -23.5, lon: -46.6, intensity: 0.95 },
  { lat: -33.9, lon: 151.2, intensity: 0.9 },
];

const THREAT_LINKS: Array<[[number, number], [number, number]]> = [
  [[35.7, 139.7], [37.8, -122.4]],
  [[51.5, -0.1], [40.7, -74.0]],
  [[28.6, 77.2], [52.5, 13.4]],
  [[1.35, 103.8], [-33.9, 151.2]],
  [[55.7, 37.6], [25.2, 55.3]],
  [[31.2, 121.5], [1.35, 103.8]],
];

const DEG = Math.PI / 180;

function pointInPolygon(lon: number, lat: number, poly: Array<[number, number]>): boolean {
  let inside = false;
  for (let i = 0, j = poly.length - 1; i < poly.length; j = i++) {
    const xi = poly[i][0];
    const yi = poly[i][1];
    const xj = poly[j][0];
    const yj = poly[j][1];
    const intersect =
      yi > lat !== yj > lat && lon < ((xj - xi) * (lat - yi)) / (yj - yi + 1e-9) + xi;
    if (intersect) inside = !inside;
  }
  return inside;
}

function isLandCoordinate(lon: number, lat: number): boolean {
  for (let i = 0; i < LANDMASS_POLYGONS.length; i++) {
    if (pointInPolygon(lon, lat, LANDMASS_POLYGONS[i])) return true;
  }
  return false;
}

function generateEarthDots(): LandDot[] {
  const dots: LandDot[] = [];
  const latStep = 2.05;
  for (let lat = -54; lat <= 78; lat += latStep) {
    const cosLat = Math.max(0.28, Math.cos(lat * DEG));
    const lonStep = latStep / cosLat;
    for (let lon = -179; lon < 180; lon += lonStep) {
      if (!isLandCoordinate(lon, lat)) continue;
      const coastal =
        !isLandCoordinate(lon + lonStep, lat) ||
        !isLandCoordinate(lon - lonStep, lat) ||
        !isLandCoordinate(lon, lat + latStep) ||
        !isLandCoordinate(lon, lat - latStep);

      let cityGlow = 0;
      for (const c of CITY_LIGHTS) {
        const dLat = lat - c.lat;
        const dLon = lon - c.lon;
        const d2 = dLat * dLat + dLon * dLon;
        if (d2 < 24) {
          cityGlow = Math.max(cityGlow, c.intensity * (1 - d2 / 24));
        }
      }

      dots.push({
        lat,
        lon,
        coastal,
        cityGlow,
        phase: Math.abs(Math.sin(lat * 12.9898 + lon * 78.233)) * Math.PI * 2,
      });
    }
  }
  return dots;
}

function projectPoint(
  latDeg: number,
  lonDeg: number,
  rotRad: number,
  tiltRad: number,
  cx: number,
  cy: number,
  R: number
) {
  const lat = latDeg * DEG;
  const lon = lonDeg * DEG + rotRad;

  const x0 = Math.cos(lat) * Math.sin(lon);
  const y0 = Math.sin(lat);
  const z0 = Math.cos(lat) * Math.cos(lon);

  const cosT = Math.cos(tiltRad);
  const sinT = Math.sin(tiltRad);
  const y1 = y0 * cosT - z0 * sinT;
  const z1 = y0 * sinT + z0 * cosT;

  return {
    x: cx + x0 * R,
    y: cy - y1 * R,
    z: z1,
  };
}

export function OrbitalEarthHero() {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;

    const prefersReduced =
      typeof window !== "undefined" &&
      window.matchMedia("(prefers-reduced-motion: reduce)").matches;

    const landDots = generateEarthDots();

    let width = 0;
    let height = 0;
    let dpr = 1;

    const resize = () => {
      const rect = canvas.getBoundingClientRect();
      width = Math.max(1, rect.width);
      height = Math.max(1, rect.height);
      dpr = Math.min(2, window.devicePixelRatio || 1);
      canvas.width = Math.round(width * dpr);
      canvas.height = Math.round(height * dpr);
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    };

    resize();
    const ro = new ResizeObserver(resize);
    ro.observe(canvas);

    // Start rotating across Europe / Africa / Asia
    let rotRad = -0.85;
    const tiltRad = 0.24;
    let rafId = 0;
    let lastTime = performance.now();

    const drawFrame = (now: number) => {
      const dt = Math.min(0.05, (now - lastTime) / 1000);
      lastTime = now;
      const tSec = now * 0.001;

      if (!prefersReduced) {
        rotRad += dt * 0.09; // smooth steady planetary rotation
      }

      ctx.clearRect(0, 0, width, height);

      // Sleek, smaller 3D Earth suspended in lower-middle orbital frame
      const isCompact = width < 640;
      const R = isCompact
        ? Math.min(width * 0.36, 152)
        : Math.min(width * 0.2, height * 0.28, 224);
      const cx = width * 0.5;
      const cy = isCompact ? height * 0.67 : height * 0.66;

      // 1. Outer atmospheric corona around the smaller sphere
      const outerHalo = ctx.createRadialGradient(
        cx,
        cy,
        R * 0.88,
        cx,
        cy,
        R + (isCompact ? 55 : 95)
      );
      outerHalo.addColorStop(0, "rgba(56, 189, 248, 0.58)");
      outerHalo.addColorStop(0.32, "rgba(30, 144, 255, 0.26)");
      outerHalo.addColorStop(0.68, "rgba(11, 58, 143, 0.08)");
      outerHalo.addColorStop(1, "rgba(0, 0, 0, 0)");

      ctx.beginPath();
      ctx.arc(cx, cy, R + (isCompact ? 55 : 95), 0, Math.PI * 2);
      ctx.fillStyle = outerHalo;
      ctx.fill();

      // 2. Clipped Sphere Ocean & Atmospheric Lighting
      ctx.save();
      ctx.beginPath();
      ctx.arc(cx, cy, R, 0, Math.PI * 2);
      ctx.clip();

      // Deep ocean sphere shading with upper-right sunlight highlight and dark night-side falloff
      const oceanGrad = ctx.createRadialGradient(
        cx + R * 0.36,
        cy - R * 0.36,
        R * 0.06,
        cx - R * 0.15,
        cy + R * 0.18,
        R * 1.15
      );
      oceanGrad.addColorStop(0, "#1C74E8");
      oceanGrad.addColorStop(0.32, "#0B3B91");
      oceanGrad.addColorStop(0.7, "#04163A");
      oceanGrad.addColorStop(1, "#010615");
      ctx.fillStyle = oceanGrad;
      ctx.fillRect(cx - R, cy - R, R * 2, R * 2);

      // Faint latitude/longitude grid on the ocean
      ctx.strokeStyle = "rgba(125, 211, 252, 0.075)";
      ctx.lineWidth = 0.7;
      for (let lat = -60; lat <= 60; lat += 30) {
        ctx.beginPath();
        let started = false;
        for (let lon = -180; lon <= 180; lon += 10) {
          const p = projectPoint(lat, lon, rotRad, tiltRad, cx, cy, R);
          if (p.z > 0) {
            if (!started) {
              ctx.moveTo(p.x, p.y);
              started = true;
            } else {
              ctx.lineTo(p.x, p.y);
            }
          } else {
            started = false;
          }
        }
        ctx.stroke();
      }

      // 3. Continents consisting solely of crisp 3D-projected dots
      const baseDotSize = isCompact ? 1.05 : 1.35;
      for (let i = 0; i < landDots.length; i++) {
        const d = landDots[i];
        const p = projectPoint(d.lat, d.lon, rotRad, tiltRad, cx, cy, R);
        if (p.z <= 0.01) continue;

        // Directional sunlight factor (brighter on upper-right hemisphere)
        const nx = (p.x - cx) / R;
        const ny = (p.y - cy) / R;
        const sun = Math.max(0.18, Math.min(1, 0.56 + nx * 0.42 - ny * 0.36));

        const depthAlpha = Math.min(1, Math.pow(p.z, 0.65) * sun * 1.25);
        const dotR = baseDotSize * (0.55 + 0.55 * p.z) + (d.coastal ? 0.22 : 0);

        if (d.cityGlow > 0.22) {
          const shimmer = prefersReduced
            ? 1
            : 0.75 + 0.25 * Math.sin(tSec * 2.1 + d.phase);
          ctx.fillStyle = `rgba(224, 247, 255, ${Math.min(0.95, depthAlpha * shimmer * 1.15)})`;
        } else if (d.coastal) {
          ctx.fillStyle = `rgba(125, 211, 252, ${Math.min(0.9, depthAlpha * 0.98)})`;
        } else {
          ctx.fillStyle = `rgba(56, 189, 248, ${Math.min(0.82, depthAlpha * 0.85)})`;
        }

        ctx.beginPath();
        ctx.arc(p.x, p.y, dotR, 0, Math.PI * 2);
        ctx.fill();
      }

      // 4. Orbital threat-tracking arcs arcing softly above visible hubs
      for (let idx = 0; idx < THREAT_LINKS.length; idx++) {
        const [a, b] = THREAT_LINKS[idx];
        const steps = 26;
        ctx.beginPath();
        let started = false;
        for (let s = 0; s <= steps; s++) {
          const frac = s / steps;
          const lat = a[0] + (b[0] - a[0]) * frac;
          let dLon = b[1] - a[1];
          if (dLon > 180) dLon -= 360;
          if (dLon < -180) dLon += 360;
          const lon = a[1] + dLon * frac;
          const lift = Math.sin(frac * Math.PI) * 0.06;
          const p = projectPoint(lat, lon, rotRad, tiltRad, cx, cy, R * (1 + lift));
          if (p.z > 0.04) {
            if (!started) {
              ctx.moveTo(p.x, p.y);
              started = true;
            } else {
              ctx.lineTo(p.x, p.y);
            }
          } else {
            started = false;
          }
        }
        ctx.strokeStyle = "rgba(34, 211, 238, 0.34)";
        ctx.lineWidth = 1.1;
        ctx.stroke();
      }

      // 5. Inner Fresnel atmospheric limb glow around entire Earth edge
      const innerRim = ctx.createRadialGradient(cx, cy, R * 0.68, cx, cy, R);
      innerRim.addColorStop(0, "rgba(0, 0, 0, 0)");
      innerRim.addColorStop(0.7, "rgba(30, 144, 255, 0.16)");
      innerRim.addColorStop(0.92, "rgba(56, 189, 248, 0.66)");
      innerRim.addColorStop(1, "rgba(224, 247, 255, 0.92)");
      ctx.fillStyle = innerRim;
      ctx.fillRect(cx - R, cy - R, R * 2, R * 2);

      // Gentle lower-left night shadow crescent for 3D spherical realism
      const shadow = ctx.createRadialGradient(
        cx - R * 0.45,
        cy + R * 0.42,
        R * 0.15,
        cx,
        cy,
        R * 1.1
      );
      shadow.addColorStop(0, "rgba(1, 3, 12, 0.58)");
      shadow.addColorStop(0.55, "rgba(1, 4, 15, 0.18)");
      shadow.addColorStop(1, "rgba(0, 0, 0, 0)");
      ctx.fillStyle = shadow;
      ctx.fillRect(cx - R, cy - R, R * 2, R * 2);

      ctx.restore();

      // 6. Crisp glowing orbital limb arc + upper-right sunlight flare
      ctx.save();
      ctx.beginPath();
      ctx.arc(cx, cy, R, 0, Math.PI * 2);
      ctx.strokeStyle = "rgba(186, 230, 253, 0.65)";
      ctx.lineWidth = 1.4;
      ctx.shadowColor = "#38BDF8";
      ctx.shadowBlur = 22;
      ctx.stroke();
      ctx.restore();

      const flareAngle = -Math.PI / 4; // upper-right limb sun glint
      const fx = cx + Math.cos(flareAngle) * R;
      const fy = cy + Math.sin(flareAngle) * R;
      const flareR = isCompact ? 72 : 120;
      const flareGrad = ctx.createRadialGradient(fx, fy, 0, fx, fy, flareR);
      flareGrad.addColorStop(0, "rgba(255, 255, 255, 0.92)");
      flareGrad.addColorStop(0.18, "rgba(186, 230, 253, 0.65)");
      flareGrad.addColorStop(0.5, "rgba(30, 144, 255, 0.2)");
      flareGrad.addColorStop(1, "rgba(0, 0, 0, 0)");
      ctx.fillStyle = flareGrad;
      ctx.beginPath();
      ctx.arc(fx, fy, flareR, 0, Math.PI * 2);
      ctx.fill();

      if (!prefersReduced) {
        rafId = requestAnimationFrame(drawFrame);
      }
    };

    rafId = requestAnimationFrame(drawFrame);

    return () => {
      cancelAnimationFrame(rafId);
      ro.disconnect();
    };
  }, []);

  return (
    <canvas
      ref={canvasRef}
      aria-hidden="true"
      className="pointer-events-none absolute inset-0 h-full w-full"
    />
  );
}
