"use client";

import { useRef, useState, type ReactNode } from "react";
import { Download } from "lucide-react";
import { GodsEye } from "@/components/GodsEye";
import { GlassCard } from "@/components/ui/GlassCard";

async function downloadSvgElementAsPng(svg: SVGSVGElement, title: string, filename: string) {
  const clone = svg.cloneNode(true) as SVGSVGElement;
  const viewBox = svg.getAttribute("viewBox")?.split(/\s+/).map(Number);
  const w = viewBox && viewBox.length === 4 ? viewBox[2] : svg.clientWidth || 640;
  const h = viewBox && viewBox.length === 4 ? viewBox[3] : svg.clientHeight || 320;
  const headerH = 44;
  const totalW = w;
  const totalH = h + headerH;

  // Build wrapper SVG with dark card background + chart title so PNG is self-contained
  const wrapper = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  wrapper.setAttribute("xmlns", "http://www.w3.org/2000/svg");
  wrapper.setAttribute("width", String(totalW * 2));
  wrapper.setAttribute("height", String(totalH * 2));
  wrapper.setAttribute("viewBox", `0 0 ${totalW} ${totalH}`);

  const bg = document.createElementNS("http://www.w3.org/2000/svg", "rect");
  bg.setAttribute("x", "0");
  bg.setAttribute("y", "0");
  bg.setAttribute("width", String(totalW));
  bg.setAttribute("height", String(totalH));
  bg.setAttribute("rx", "12");
  bg.setAttribute("fill", "#070d1c");
  wrapper.appendChild(bg);

  const label = document.createElementNS("http://www.w3.org/2000/svg", "text");
  label.setAttribute("x", "18");
  label.setAttribute("y", "26");
  label.setAttribute("fill", "#f8fafc");
  label.setAttribute("font-size", "14");
  label.setAttribute("font-weight", "600");
  label.setAttribute("font-family", "system-ui, -apple-system, Segoe UI, sans-serif");
  label.textContent = `GOD'S Eye — ${title}`;
  wrapper.appendChild(label);

  const innerGroup = document.createElementNS("http://www.w3.org/2000/svg", "g");
  innerGroup.setAttribute("transform", `translate(0, ${headerH})`);
  clone.setAttribute("width", String(w));
  clone.setAttribute("height", String(h));
  innerGroup.appendChild(clone);
  wrapper.appendChild(innerGroup);

  const xml = new XMLSerializer().serializeToString(wrapper);
  const blob = new Blob([xml], { type: "image/svg+xml;charset=utf-8" });
  const url = URL.createObjectURL(blob);

  try {
    const img = new Image();
    await new Promise<void>((resolve, reject) => {
      img.onload = () => resolve();
      img.onerror = () => reject(new Error("SVG render failed"));
      img.src = url;
    });
    const canvas = document.createElement("canvas");
    canvas.width = totalW * 2;
    canvas.height = totalH * 2;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;
    ctx.fillStyle = "#070d1c";
    ctx.fillRect(0, 0, canvas.width, canvas.height);
    ctx.drawImage(img, 0, 0);

    canvas.toBlob((pngBlob) => {
      if (!pngBlob) return;
      const dlUrl = URL.createObjectURL(pngBlob);
      const a = document.createElement("a");
      a.href = dlUrl;
      a.download = `${filename}.png`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(dlUrl), 1000);
    }, "image/png");
  } finally {
    URL.revokeObjectURL(url);
  }
}

export function ChartCard({
  title,
  subtitle,
  loading,
  isEmpty,
  emptyMessage = "No data in this range",
  filename,
  headerAction,
  showPngButton = true,
  children,
}: {
  title: string;
  subtitle?: string;
  loading?: boolean;
  isEmpty?: boolean;
  emptyMessage?: string;
  filename?: string;
  headerAction?: ReactNode;
  showPngButton?: boolean;
  children: ReactNode;
}) {
  const containerRef = useRef<HTMLDivElement>(null);
  const [exporting, setExporting] = useState(false);

  async function handleExport() {
    const svg = containerRef.current?.querySelector("svg");
    if (!svg) return;
    setExporting(true);
    try {
      const slug = (filename || title).toLowerCase().replace(/[^a-z0-9]+/g, "-");
      await downloadSvgElementAsPng(svg, title, slug);
    } finally {
      setExporting(false);
    }
  }

  return (
    <GlassCard className="p-4 flex flex-col">
      <div className="mb-3 flex items-start justify-between gap-2">
        <div className="min-w-0">
          <h3 className="font-hud text-sm font-bold tracking-wide uppercase text-[#E6F1FF] truncate">
            {title}
          </h3>
          {subtitle && <p className="mt-0.5 text-xs text-[#8FA9CC]">{subtitle}</p>}
        </div>
        <div className="flex items-center gap-1.5 shrink-0">
          {headerAction}
          {showPngButton && !loading && !isEmpty && (
            <button
              type="button"
              onClick={handleExport}
              disabled={exporting}
              title="Download chart as PNG"
              className="inline-flex items-center gap-1 hud-chamfer-sm border border-sky-400/35 bg-[#020611]/90 px-2 py-1 font-mono text-[10px] uppercase tracking-wider font-medium text-[#7DD3FC] hover:border-cyan-400 hover:text-white disabled:opacity-50 cursor-pointer"
            >
              <Download className="h-3 w-3" />
              PNG
            </button>
          )}
        </div>
      </div>

      <div ref={containerRef} className="flex-1 min-h-[210px] flex flex-col justify-center">
        {loading ? (
          <div className="h-[210px] w-full animate-pulse rounded border border-sky-400/20 bg-gradient-to-r from-[#020611] via-[#0B3A8F]/25 to-[#020611] flex items-center justify-center">
            <GodsEye variant="loader" size={48} />
          </div>
        ) : isEmpty ? (
          <div className="flex h-[210px] flex-col items-center justify-center gap-2 rounded border border-dashed border-sky-400/25 bg-[#020611]/55 text-xs text-[#8FA9CC]">
            <GodsEye variant="closed" size={56} />
            <span className="font-mono text-[11px]">{emptyMessage}</span>
          </div>
        ) : (
          children
        )}
      </div>
    </GlassCard>
  );
}

export function SparklineSvg({
  values,
  color = "#38bdf8",
  width = 86,
  height = 28,
}: {
  values: number[];
  color?: string;
  width?: number;
  height?: number;
}) {
  if (!values.length) {
    return <div style={{ width, height }} className="opacity-30" />;
  }
  const max = Math.max(...values, 1);
  const min = Math.min(...values, 0);
  const span = Math.max(max - min, 1);
  const pad = 2;
  const pts = values.map((v, i) => {
    const x =
      values.length === 1
        ? width / 2
        : pad + (i / (values.length - 1)) * (width - pad * 2);
    const y = height - pad - ((v - min) / span) * (height - pad * 2);
    return `${x.toFixed(1)},${y.toFixed(1)}`;
  });

  const firstX = pad;
  const lastX = values.length === 1 ? width / 2 : width - pad;
  const areaPts = `${firstX},${height - pad} ${pts.join(" ")} ${lastX},${height - pad}`;

  return (
    <svg width={width} height={height} viewBox={`0 0 ${width} ${height}`} className="overflow-visible">
      <polygon points={areaPts} fill={color} fillOpacity={0.14} />
      <polyline
        fill="none"
        stroke={color}
        strokeWidth="1.8"
        strokeLinecap="round"
        strokeLinejoin="round"
        points={pts.join(" ")}
      />
    </svg>
  );
}

export interface MatrixPoint {
  cveId: string;
  cvss: number;
  epss: number; // 0..100
  isKev: boolean;
  severity: string;
  priority: number;
}

export function ScatterMatrixChart({
  points,
  severityColors,
  onSelectCve,
}: {
  points: MatrixPoint[];
  severityColors: Record<string, string>;
  onSelectCve?: (cveId: string) => void;
}) {
  const [hovered, setHovered] = useState<MatrixPoint | null>(null);
  const W = 540;
  const H = 250;
  const pad = { top: 18, right: 18, bottom: 34, left: 44 };
  const plotW = W - pad.left - pad.right;
  const plotH = H - pad.top - pad.bottom;

  const toX = (cvss: number) => pad.left + (Math.min(10, Math.max(0, cvss)) / 10) * plotW;
  const toY = (epss: number) => pad.top + plotH - (Math.min(100, Math.max(0, epss)) / 100) * plotH;

  // PATCH NOW box: CVSS >= 7, EPSS >= 50%
  const patchX = toX(7);
  const patchY = toY(100);
  const patchW = toX(10) - patchX;
  const patchH = toY(50) - patchY;

  return (
    <div className="space-y-2">
      <svg viewBox={`0 0 ${W} ${H}`} className="w-full h-auto">
        {[0, 25, 50, 75, 100].map((yVal) => {
          const y = toY(yVal);
          return (
            <g key={yVal}>
              <line x1={pad.left} y1={y} x2={W - pad.right} y2={y} stroke="#1e293b" strokeWidth="1" />
              <text
                x={pad.left - 6}
                y={y + 3}
                textAnchor="end"
                fill="#cbd5e1"
                fontSize="10"
                fontFamily="monospace"
              >
                {yVal}%
              </text>
            </g>
          );
        })}

        {[0, 2, 4, 6, 8, 10].map((xVal) => {
          const x = toX(xVal);
          return (
            <g key={xVal}>
              <line x1={x} y1={pad.top} x2={x} y2={H - pad.bottom} stroke="#1e293b" strokeWidth="1" />
              <text
                x={x}
                y={H - pad.bottom + 14}
                textAnchor="middle"
                fill="#cbd5e1"
                fontSize="10"
                fontFamily="monospace"
              >
                {xVal}
              </text>
            </g>
          );
        })}

        {/* PATCH NOW zone */}
        <rect
          x={patchX}
          y={patchY}
          width={patchW}
          height={patchH}
          fill="#f43f5e"
          fillOpacity={0.12}
          stroke="#f43f5e"
          strokeDasharray="4 3"
          strokeWidth="1"
        />
        <text
          x={W - pad.right - 6}
          y={patchY + 14}
          textAnchor="end"
          fill="#fda4af"
          fontSize="10"
          fontWeight="700"
        >
          PATCH NOW
        </text>

        {/* Axis labels */}
        <text x={pad.left + plotW / 2} y={H - 4} textAnchor="middle" fill="#cbd5e1" fontSize="10">
          CVSS Score (0 – 10)
        </text>
        <text
          x={12}
          y={pad.top + plotH / 2}
          textAnchor="middle"
          fill="#cbd5e1"
          fontSize="10"
          transform={`rotate(-90 12 ${pad.top + plotH / 2})`}
        >
          EPSS (%)
        </text>

        {/* Non-KEV first, KEV on top */}
        {points
          .slice()
          .sort((a, b) => Number(a.isKev) - Number(b.isKev))
          .map((p) => {
            const cx = toX(p.cvss);
            const cy = toY(p.epss);
            const fill = p.isKev
              ? "#f59e0b"
              : severityColors[p.severity.toUpperCase()] ?? "#38bdf8";
            return (
              <circle
                key={p.cveId}
                cx={cx}
                cy={cy}
                r={p.isKev ? 5.2 : 3.6}
                fill={fill}
                fillOpacity={p.isKev ? 0.95 : 0.72}
                stroke={p.isKev ? "#fef3c7" : "#020617"}
                strokeWidth={p.isKev ? 1.5 : 0.7}
                className="cursor-pointer transition-transform hover:scale-125"
                onMouseEnter={() => setHovered(p)}
                onMouseLeave={() => setHovered(null)}
                onClick={() => onSelectCve?.(p.cveId)}
              />
            );
          })}
      </svg>

      <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-300">
        <div className="flex flex-wrap items-center gap-3">
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-full bg-amber-500 ring-1 ring-amber-200" />
            CISA KEV
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-full bg-rose-500" />
            Critical
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-full bg-orange-500" />
            High
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-full bg-sky-400" />
            Med/Low
          </span>
        </div>
        <span className="font-mono text-sky-300">
          {hovered
            ? `${hovered.cveId} · CVSS ${hovered.cvss} · EPSS ${hovered.epss}%${hovered.isKev ? " · KEV" : ""}`
            : "Click any dot to inspect CVE"}
        </span>
      </div>
    </div>
  );
}

export interface StackedSeries {
  key: string;
  label: string;
  color: string;
}

export function StackedBarChart({
  data,
  series,
  onSeriesClick,
  onBarClick,
}: {
  data: Array<{ label: string; values: Record<string, number> }>;
  series: StackedSeries[];
  onSeriesClick?: (key: string) => void;
  onBarClick?: (label: string) => void;
}) {
  const [hoveredIdx, setHoveredIdx] = useState<number | null>(null);
  const W = 540;
  const H = 220;
  const pad = { top: 14, right: 12, bottom: 28, left: 42 };
  const plotW = W - pad.left - pad.right;
  const plotH = H - pad.top - pad.bottom;

  const totals = data.map((d) =>
    series.reduce((sum, s) => sum + (d.values[s.key] ?? 0), 0)
  );
  const maxVal = Math.max(...totals, 1);
  const barStep = data.length > 0 ? plotW / data.length : plotW;
  const barW = Math.max(3, Math.min(26, barStep * 0.72));
  const labelStride = Math.max(1, Math.ceil(data.length / 7));

  return (
    <div className="space-y-2">
      <svg viewBox={`0 0 ${W} ${H}`} className="w-full h-auto">
        {[0, 0.25, 0.5, 0.75, 1].map((t) => {
          const val = Math.round(maxVal * t);
          const y = pad.top + plotH - t * plotH;
          return (
            <g key={t}>
              <line x1={pad.left} y1={y} x2={W - pad.right} y2={y} stroke="#1e293b" strokeWidth="1" />
              <text
                x={pad.left - 6}
                y={y + 3}
                textAnchor="end"
                fill="#cbd5e1"
                fontSize="10"
                fontFamily="monospace"
              >
                {val}
              </text>
            </g>
          );
        })}

        {data.map((d, i) => {
          const xCenter = pad.left + i * barStep + barStep / 2;
          const x = xCenter - barW / 2;
          let yOffset = pad.top + plotH;
          return (
            <g
              key={d.label}
              className={onBarClick ? "cursor-pointer" : undefined}
              onMouseEnter={() => setHoveredIdx(i)}
              onMouseLeave={() => setHoveredIdx(null)}
              onClick={() => onBarClick?.(d.label)}
            >
              {series.map((s) => {
                const v = d.values[s.key] ?? 0;
                if (v <= 0) return null;
                const segH = Math.max(1.5, (v / maxVal) * plotH);
                yOffset -= segH;
                return (
                  <rect
                    key={s.key}
                    x={x}
                    y={yOffset}
                    width={barW}
                    height={segH}
                    fill={s.color}
                    fillOpacity={hoveredIdx === null || hoveredIdx === i ? 0.92 : 0.45}
                    rx={1}
                  />
                );
              })}
              {i % labelStride === 0 && (
                <text
                  x={xCenter}
                  y={H - 8}
                  textAnchor="middle"
                  fill="#cbd5e1"
                  fontSize="9.5"
                  fontFamily="monospace"
                >
                  {d.label.length > 5 ? d.label.slice(5) : d.label}
                </text>
              )}
            </g>
          );
        })}
      </svg>

      <div className="flex flex-wrap items-center justify-between gap-2 text-[11px]">
        <div className="flex flex-wrap items-center gap-2.5">
          {series.map((s) => (
            <button
              key={s.key}
              type="button"
              onClick={() => onSeriesClick?.(s.key)}
              className={`inline-flex items-center gap-1.5 text-slate-200 ${
                onSeriesClick ? "hover:text-sky-300 cursor-pointer" : "cursor-default"
              }`}
            >
              <span className="h-2.5 w-2.5 rounded-sm" style={{ backgroundColor: s.color }} />
              {s.label}
            </button>
          ))}
        </div>
        {hoveredIdx !== null && data[hoveredIdx] && (
          <span className="font-mono text-sky-300">
            {data[hoveredIdx].label}:{" "}
            {series
              .filter((s) => (data[hoveredIdx].values[s.key] ?? 0) > 0)
              .map((s) => `${s.label} ${data[hoveredIdx].values[s.key]}`)
              .join(" · ") || "0"}
          </span>
        )}
      </div>
    </div>
  );
}

export function DonutChart({
  slices,
  activeLabel,
  onSelect,
  centerLabel = "Total",
}: {
  slices: Array<{ label: string; count: number; color: string }>;
  activeLabel?: string | null;
  onSelect?: (label: string) => void;
  centerLabel?: string;
}) {
  const total = slices.reduce((acc, s) => acc + s.count, 0);
  const cx = 92;
  const cy = 92;
  const r = 64;
  const strokeW = 24;
  const circ = 2 * Math.PI * r;
  let offset = 0;

  return (
    <div className="flex flex-col sm:flex-row items-center gap-4">
      <svg viewBox="0 0 184 184" className="w-40 h-40 shrink-0">
        <circle cx={cx} cy={cy} r={r} fill="none" stroke="#1e293b" strokeWidth={strokeW} />
        {total > 0 &&
          slices.map((s) => {
            if (s.count <= 0) return null;
            const len = (s.count / total) * circ;
            const dashOffset = -offset;
            offset += len;
            const isDimmed = activeLabel && activeLabel !== s.label;
            return (
              <circle
                key={s.label}
                cx={cx}
                cy={cy}
                r={r}
                fill="none"
                stroke={s.color}
                strokeWidth={activeLabel === s.label ? strokeW + 4 : strokeW}
                strokeDasharray={`${len} ${circ - len}`}
                strokeDashoffset={dashOffset}
                transform={`rotate(-90 ${cx} ${cy})`}
                className={onSelect ? "cursor-pointer transition-opacity" : undefined}
                opacity={isDimmed ? 0.35 : 0.95}
                onClick={() => onSelect?.(s.label)}
              />
            );
          })}
        <text x={cx} y={cy - 4} textAnchor="middle" fill="#f8fafc" fontSize="20" fontWeight="700">
          {total.toLocaleString()}
        </text>
        <text x={cx} y={cy + 14} textAnchor="middle" fill="#cbd5e1" fontSize="11">
          {centerLabel}
        </text>
      </svg>

      <div className="flex-1 w-full space-y-1.5">
        {slices.map((s) => {
          const pct = total > 0 ? Math.round((s.count / total) * 100) : 0;
          const active = activeLabel === s.label;
          return (
            <button
              key={s.label}
              type="button"
              onClick={() => onSelect?.(s.label)}
              className={`flex w-full items-center justify-between rounded-md px-2.5 py-1.5 text-xs transition ${
                active
                  ? "border border-sky-500/60 bg-sky-500/10 text-white"
                  : "border border-slate-800/80 bg-slate-950/60 text-slate-200 hover:border-slate-700"
              }`}
            >
              <span className="inline-flex items-center gap-2 font-medium">
                <span className="h-2.5 w-2.5 rounded-full" style={{ backgroundColor: s.color }} />
                {s.label}
              </span>
              <span className="font-mono text-slate-300">
                {s.count.toLocaleString()} ({pct}%)
              </span>
            </button>
          );
        })}
      </div>
    </div>
  );
}

export function HorizontalBarChart({
  items,
  color = "#38bdf8",
  colorForLabel,
  onSelect,
}: {
  items: Array<{ label: string; count: number }>;
  color?: string;
  colorForLabel?: (label: string) => string;
  onSelect?: (label: string) => void;
}) {
  const shown = items.slice(0, 8);
  const max = Math.max(...shown.map((i) => i.count), 1);
  const rowH = 28;
  const W = 520;
  const H = Math.max(80, shown.length * rowH + 8);
  const labelW = 160;
  const countW = 54;
  const barAreaW = W - labelW - countW - 12;

  return (
    <svg viewBox={`0 0 ${W} ${H}`} className="w-full h-auto">
      {shown.map((item, idx) => {
        const y = idx * rowH + 6;
        const fill = colorForLabel ? colorForLabel(item.label) : color;
        const w = Math.max(4, (item.count / max) * barAreaW);
        const text =
          item.label.length > 22 ? `${item.label.slice(0, 20)}…` : item.label;
        return (
          <g
            key={item.label}
            className={onSelect ? "cursor-pointer" : undefined}
            onClick={() => onSelect?.(item.label)}
          >
            <text
              x={labelW - 8}
              y={y + 14}
              textAnchor="end"
              fill="#e2e8f0"
              fontSize="11"
              fontFamily="system-ui, sans-serif"
            >
              {text}
            </text>
            <rect
              x={labelW}
              y={y + 3}
              width={barAreaW}
              height={16}
              rx={4}
              fill="#0f172a"
            />
            <rect
              x={labelW}
              y={y + 3}
              width={w}
              height={16}
              rx={4}
              fill={fill}
              fillOpacity={0.88}
            />
            <text
              x={labelW + barAreaW + 8}
              y={y + 15}
              textAnchor="start"
              fill="#cbd5e1"
              fontSize="11"
              fontFamily="monospace"
            >
              {item.count.toLocaleString()}
            </text>
          </g>
        );
      })}
    </svg>
  );
}

export function HistogramChart({
  bars,
  defaultColor = "#38bdf8",
  onSelect,
}: {
  bars: Array<{ label: string; count: number; color?: string; subtitle?: string }>;
  defaultColor?: string;
  onSelect?: (label: string) => void;
}) {
  const [hovered, setHovered] = useState<number | null>(null);
  const W = 520;
  const H = 210;
  const pad = { top: 20, right: 12, bottom: 32, left: 38 };
  const plotW = W - pad.left - pad.right;
  const plotH = H - pad.top - pad.bottom;
  const max = Math.max(...bars.map((b) => b.count), 1);
  const step = bars.length > 0 ? plotW / bars.length : plotW;
  const barW = Math.max(10, Math.min(44, step * 0.66));

  return (
    <div className="space-y-1.5">
      <svg viewBox={`0 0 ${W} ${H}`} className="w-full h-auto">
        {[0, 0.5, 1].map((t) => {
          const y = pad.top + plotH - t * plotH;
          return (
            <g key={t}>
              <line x1={pad.left} y1={y} x2={W - pad.right} y2={y} stroke="#1e293b" strokeWidth="1" />
              <text x={pad.left - 6} y={y + 3} textAnchor="end" fill="#cbd5e1" fontSize="10" fontFamily="monospace">
                {Math.round(max * t)}
              </text>
            </g>
          );
        })}

        {bars.map((b, idx) => {
          const xCenter = pad.left + idx * step + step / 2;
          const x = xCenter - barW / 2;
          const h = b.count > 0 ? Math.max(4, (b.count / max) * plotH) : 2;
          const y = pad.top + plotH - h;
          const fill = b.color ?? defaultColor;
          return (
            <g
              key={`${b.label}-${idx}`}
              className={onSelect ? "cursor-pointer" : undefined}
              onMouseEnter={() => setHovered(idx)}
              onMouseLeave={() => setHovered(null)}
              onClick={() => onSelect?.(b.label)}
            >
              <rect
                x={x}
                y={y}
                width={barW}
                height={h}
                rx={4}
                fill={fill}
                fillOpacity={hovered === null || hovered === idx ? 0.9 : 0.48}
              />
              <text
                x={xCenter}
                y={Math.max(12, y - 4)}
                textAnchor="middle"
                fill="#f8fafc"
                fontSize="10"
                fontFamily="monospace"
              >
                {b.count}
              </text>
              <text
                x={xCenter}
                y={H - 10}
                textAnchor="middle"
                fill="#cbd5e1"
                fontSize="9.5"
                fontFamily="monospace"
              >
                {b.label.length > 9 ? `${b.label.slice(0, 8)}…` : b.label}
              </text>
            </g>
          );
        })}
      </svg>
      {hovered !== null && bars[hovered]?.subtitle && (
        <div className="text-[11px] text-sky-300 font-mono text-right">
          {bars[hovered].subtitle}
        </div>
      )}
    </div>
  );
}

export function KevCountdownSvgChart({
  items,
  onSelectCve,
}: {
  items: Array<{
    cveId: string;
    dueDate: string;
    daysLeft: number;
    ransomware: boolean;
    component: string;
  }>;
  onSelectCve?: (cveId: string) => void;
}) {
  const shown = items.slice(0, 7);
  const rowH = 34;
  const W = 520;
  const H = Math.max(80, shown.length * rowH + 6);

  return (
    <svg viewBox={`0 0 ${W} ${H}`} className="w-full h-auto">
      {shown.map((item, idx) => {
        const y = idx * rowH + 4;
        const barColor =
          item.daysLeft <= 0
            ? "#f43f5e"
            : item.daysLeft <= 14
            ? "#f59e0b"
            : "#38bdf8";
        const pct = item.daysLeft <= 0 ? 100 : Math.max(12, Math.min(100, ((45 - item.daysLeft) / 45) * 100));
        const comp = item.component.length > 18 ? `${item.component.slice(0, 16)}…` : item.component;
        return (
          <g
            key={item.cveId}
            className="cursor-pointer"
            onClick={() => onSelectCve?.(item.cveId)}
          >
            <rect x={0} y={y} width={W} height={28} rx={6} fill="#0f172a" stroke="#1e293b" strokeWidth="1" />
            <text x={10} y={y + 18} fill="#7dd3fc" fontSize="11" fontWeight="600" fontFamily="monospace">
              {item.cveId}
            </text>
            <text x={135} y={y + 18} fill="#cbd5e1" fontSize="10.5">
              {comp}
            </text>
            <rect x={285} y={y + 9} width={135} height={10} rx={5} fill="#020617" />
            <rect x={285} y={y + 9} width={(pct / 100) * 135} height={10} rx={5} fill={barColor} />
            <text
              x={W - 10}
              y={y + 18}
              textAnchor="end"
              fill={barColor}
              fontSize="11"
              fontWeight="700"
              fontFamily="monospace"
            >
              {item.daysLeft < 0
                ? `${Math.abs(item.daysLeft)}d overdue`
                : item.daysLeft === 0
                ? "Due today"
                : `${item.daysLeft}d left`}
            </text>
          </g>
        );
      })}
    </svg>
  );
}

export function RepeatIpTimelineChart({
  timelines,
  onSelectIp,
}: {
  timelines: Array<{
    ip: string;
    points: Array<{ timestamp: string; riskScore: number; verdict: string }>;
  }>;
  onSelectIp?: (ip: string) => void;
}) {
  const [selectedIdx, setSelectedIdx] = useState(0);
  const current = timelines[selectedIdx] ?? timelines[0];
  if (!current) return null;

  const W = 520;
  const H = 200;
  const pad = { top: 18, right: 18, bottom: 30, left: 38 };
  const plotW = W - pad.left - pad.right;
  const plotH = H - pad.top - pad.bottom;

  const pts = current.points;
  const coords = pts.map((p, i) => {
    const x = pts.length === 1 ? pad.left + plotW / 2 : pad.left + (i / (pts.length - 1)) * plotW;
    const y = pad.top + plotH - (Math.min(100, Math.max(0, p.riskScore)) / 100) * plotH;
    return { x, y, ...p };
  });

  return (
    <div className="space-y-2">
      <div className="flex flex-wrap items-center gap-1.5">
        {timelines.map((t, idx) => (
          <button
            key={t.ip}
            type="button"
            onClick={() => setSelectedIdx(idx)}
            className={`rounded-md px-2 py-0.5 font-mono text-[11px] transition ${
              idx === selectedIdx
                ? "bg-sky-500/20 border border-sky-500/60 text-sky-300"
                : "border border-slate-800 bg-slate-950/70 text-slate-300 hover:text-white"
            }`}
          >
            {t.ip} ({t.points.length}x)
          </button>
        ))}
        {onSelectIp && (
          <button
            type="button"
            onClick={() => onSelectIp(current.ip)}
            className="ml-auto text-[11px] text-sky-400 hover:text-sky-300"
          >
            Open Triage →
          </button>
        )}
      </div>

      <svg viewBox={`0 0 ${W} ${H}`} className="w-full h-auto">
        {[0, 25, 50, 75, 100].map((v) => {
          const y = pad.top + plotH - (v / 100) * plotH;
          return (
            <g key={v}>
              <line x1={pad.left} y1={y} x2={W - pad.right} y2={y} stroke="#1e293b" strokeWidth="1" />
              <text x={pad.left - 6} y={y + 3} textAnchor="end" fill="#cbd5e1" fontSize="10" fontFamily="monospace">
                {v}
              </text>
            </g>
          );
        })}

        <polyline
          fill="none"
          stroke="#38bdf8"
          strokeWidth="2.2"
          points={coords.map((c) => `${c.x},${c.y}`).join(" ")}
        />
        {coords.map((c, idx) => (
          <g key={`${c.timestamp}-${idx}`}>
            <circle
              cx={c.x}
              cy={c.y}
              r={4.5}
              fill={c.riskScore >= 60 ? "#f43f5e" : c.riskScore >= 25 ? "#f59e0b" : "#10b981"}
              stroke="#020617"
              strokeWidth="1.2"
            />
            <text x={c.x} y={c.y - 8} textAnchor="middle" fill="#f8fafc" fontSize="9.5" fontFamily="monospace">
              {c.riskScore}
            </text>
            <text x={c.x} y={H - 8} textAnchor="middle" fill="#cbd5e1" fontSize="9" fontFamily="monospace">
              {c.timestamp.slice(5, 16).replace("T", " ")}
            </text>
          </g>
        ))}
      </svg>
    </div>
  );
}

export function RadialQuotaGauge({
  provider,
  used,
  limit,
  resetsInLabel,
}: {
  provider: string;
  used: number;
  limit: number;
  resetsInLabel: string;
}) {
  const pct = limit > 0 ? Math.min(100, Math.round((used / limit) * 100)) : 0;
  const color = pct >= 85 ? "#f43f5e" : pct >= 60 ? "#f59e0b" : "#38bdf8";
  const r = 24;
  const circ = 2 * Math.PI * r;
  const dash = (pct / 100) * circ;

  return (
    <div className="flex items-center gap-3 rounded-lg border border-slate-800 bg-slate-950/75 px-3 py-2.5">
      <svg width="60" height="60" viewBox="0 0 60 60" className="shrink-0">
        <circle cx="30" cy="30" r={r} fill="none" stroke="#1e293b" strokeWidth="5.5" />
        <circle
          cx="30"
          cy="30"
          r={r}
          fill="none"
          stroke={color}
          strokeWidth="5.5"
          strokeLinecap="round"
          strokeDasharray={`${dash} ${circ - dash}`}
          transform="rotate(-90 30 30)"
        />
        <text x="30" y="34" textAnchor="middle" fill="#f8fafc" fontSize="11" fontWeight="700" fontFamily="monospace">
          {pct}%
        </text>
      </svg>
      <div className="min-w-0 flex-1">
        <p className="text-xs font-semibold uppercase text-slate-100 truncate">{provider}</p>
        <p className="font-mono text-xs text-slate-200 mt-0.5">
          {used.toLocaleString()} / {limit.toLocaleString()}
        </p>
        <p className="text-[11px] text-slate-300 mt-0.5">{resetsInLabel}</p>
      </div>
    </div>
  );
}
