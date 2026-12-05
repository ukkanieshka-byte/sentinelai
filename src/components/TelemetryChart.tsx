import React, { useState } from 'react';
import type { TelemetryPoint } from '../types/telemetry';

interface TelemetryChartProps {
  series: TelemetryPoint[];
  windowSec: number;
}

const CHART_LEFT = 54;
const CHART_RIGHT = 672;
const CHART_TOP = 30;
const CHART_BOTTOM = 225;
const CHART_WIDTH = CHART_RIGHT - CHART_LEFT;
const CHART_HEIGHT = CHART_BOTTOM - CHART_TOP;
const MAX_LATENCY_MS = 1000;
const THRESHOLD_Y = CHART_BOTTOM - 0.5 * CHART_HEIGHT; // 127.5 (500ms latency threshold)

function getX(index: number, count: number): number {
  if (count <= 1) return CHART_LEFT + CHART_WIDTH / 2;
  return CHART_LEFT + (index / (count - 1)) * CHART_WIDTH;
}

function getLatencyY(ms: number): number {
  const clamped = Math.max(0, Math.min(MAX_LATENCY_MS, ms));
  return CHART_BOTTOM - (clamped / MAX_LATENCY_MS) * CHART_HEIGHT;
}

function getCpuY(pct: number): number {
  const clamped = Math.max(0, Math.min(100, pct));
  return CHART_BOTTOM - (clamped / 100) * CHART_HEIGHT;
}

export const TelemetryChart: React.FC<TelemetryChartProps> = ({ series, windowSec }) => {
  const [hoveredIndex, setHoveredIndex] = useState<number | null>(null);
  const count = series.length;

  const latencyPoints = series
    .map((pt, idx) => `${getX(idx, count).toFixed(1)},${getLatencyY(pt.p95_ms).toFixed(1)}`)
    .join(' ');
  const cpuPoints = series
    .map((pt, idx) => `${getX(idx, count).toFixed(1)},${getCpuY(pt.cpu_pct).toFixed(1)}`)
    .join(' ');

  const hoveredPoint = hoveredIndex !== null ? series[hoveredIndex] : null;
  const hoveredX = hoveredIndex !== null ? getX(hoveredIndex, count) : 0;

  const labelIndices: number[] = [];
  if (count > 0) {
    if (count <= 6) {
      for (let i = 0; i < count; i += 1) labelIndices.push(i);
    } else {
      for (let step = 0; step < 6; step += 1) {
        labelIndices.push(Math.round((step / 5) * (count - 1)));
      }
    }
  }

  return (
    <section className="bg-slate-card border border-outline-variant rounded-md p-gutter-lg flex flex-col gap-gutter-lg">
      <header className="flex flex-wrap items-center justify-between gap-gutter-md">
        <div className="flex flex-col gap-gutter-xs">
          <h2 className="font-headline text-headline-md text-on-surface">
            Telemetry Time-Series ({windowSec}s Windows · {count}/50 pts)
          </h2>
          <p className="font-body text-body-sm text-on-surface-variant">
            Correlated p95 Latency (ms) &amp; CPU Usage (%) against 500ms incident threshold
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-gutter-md">
          <div className="flex items-center gap-1.5">
            <span className="w-2.5 h-0.5 bg-primary inline-block" />
            <span className="font-mono text-label-sm text-on-surface-variant">
              p95 Latency (ms)
            </span>
          </div>
          <div className="flex items-center gap-1.5">
            <span className="w-2.5 h-0.5 bg-degraded inline-block" />
            <span className="font-mono text-label-sm text-on-surface-variant">
              CPU Usage (%)
            </span>
          </div>
          <div className="flex items-center gap-1.5">
            <span className="w-3 border-t border-dashed border-critical inline-block" />
            <span className="font-mono text-label-sm text-on-critical-container">
              Anomaly Threshold
            </span>
          </div>
        </div>
      </header>

      <div className="bg-surface-container-low border border-outline-variant rounded p-gutter-md relative">
        <svg
          viewBox="0 0 720 260"
          className="w-full h-auto block select-none"
          role="img"
          aria-label="50-point rolling chart showing p95 Latency and CPU Usage"
          onMouseLeave={() => setHoveredIndex(null)}
        >
          <line x1={CHART_LEFT} y1={30} x2={CHART_RIGHT} y2={30} className="stroke-outline-variant" strokeWidth="1" />
          <line x1={CHART_LEFT} y1={78.75} x2={CHART_RIGHT} y2={78.75} className="stroke-outline-variant" strokeWidth="1" />
          <line x1={CHART_LEFT} y1={127.5} x2={CHART_RIGHT} y2={127.5} className="stroke-outline-variant" strokeWidth="1" />
          <line x1={CHART_LEFT} y1={176.25} x2={CHART_RIGHT} y2={176.25} className="stroke-outline-variant" strokeWidth="1" />
          <line x1={CHART_LEFT} y1={225} x2={CHART_RIGHT} y2={225} className="stroke-outline-variant" strokeWidth="1" />

          <text x="46" y="34" textAnchor="end" className="fill-on-surface-variant font-mono text-[11px]">1000ms</text>
          <text x="46" y="83" textAnchor="end" className="fill-on-surface-variant font-mono text-[11px]">750ms</text>
          <text x="46" y="132" textAnchor="end" className="fill-on-surface-variant font-mono text-[11px]">500ms</text>
          <text x="46" y="180" textAnchor="end" className="fill-on-surface-variant font-mono text-[11px]">250ms</text>
          <text x="46" y="229" textAnchor="end" className="fill-on-surface-variant font-mono text-[11px]">0ms</text>

          <text x="680" y="34" textAnchor="start" className="fill-on-surface-variant font-mono text-[11px]">100%</text>
          <text x="680" y="83" textAnchor="start" className="fill-on-surface-variant font-mono text-[11px]">75%</text>
          <text x="680" y="132" textAnchor="start" className="fill-on-surface-variant font-mono text-[11px]">50%</text>
          <text x="680" y="180" textAnchor="start" className="fill-on-surface-variant font-mono text-[11px]">25%</text>
          <text x="680" y="229" textAnchor="start" className="fill-on-surface-variant font-mono text-[11px]">0%</text>

          {count > 1 &&
            series.map((pt, idx) => {
              if (!pt.anomaly) return null;
              const x = getX(idx, count);
              const slice = CHART_WIDTH / (count - 1);
              return (
                <rect
                  key={`anom-${idx}`}
                  x={Math.max(CHART_LEFT, x - slice / 2)}
                  y={CHART_TOP}
                  width={Math.min(slice, CHART_RIGHT - Math.max(CHART_LEFT, x - slice / 2))}
                  height={CHART_HEIGHT}
                  className="fill-critical/8"
                />
              );
            })}

          <line
            x1={CHART_LEFT}
            y1={THRESHOLD_Y}
            x2={CHART_RIGHT}
            y2={THRESHOLD_Y}
            className="stroke-critical"
            strokeWidth="1.5"
            strokeDasharray="5 4"
          />
          <rect x="524" y={THRESHOLD_Y - 19} width="144" height="16" rx="3" className="fill-critical-container" />
          <text x="596" y={THRESHOLD_Y - 8} textAnchor="middle" className="fill-on-critical-container font-mono text-[10px]">
            THRESHOLD: 500ms
          </text>

          {count === 0 && (
            <text
              x="360"
              y="140"
              textAnchor="middle"
              className="fill-on-surface-variant font-mono text-[12px]"
            >
              Paste a Target Service URL above and click Connect to stream telemetry...
            </text>
          )}

          {count > 1 && (
            <polyline
              fill="none"
              className="stroke-degraded"
              strokeWidth="2"
              strokeLinejoin="round"
              strokeLinecap="round"
              points={cpuPoints}
            />
          )}

          {count > 1 && (
            <polyline
              fill="none"
              className="stroke-primary"
              strokeWidth="2.25"
              strokeLinejoin="round"
              strokeLinecap="round"
              points={latencyPoints}
            />
          )}

          {count > 0 && (
            <>
              <circle
                cx={getX(count - 1, count)}
                cy={getLatencyY(series[count - 1].p95_ms)}
                r="4"
                className={`${
                  series[count - 1].anomaly ? 'fill-critical' : 'fill-primary'
                } stroke-obsidian`}
                strokeWidth="1.5"
              />
              <circle
                cx={getX(count - 1, count)}
                cy={getCpuY(series[count - 1].cpu_pct)}
                r="4"
                className="fill-degraded stroke-obsidian"
                strokeWidth="1.5"
              />
            </>
          )}

          {hoveredPoint && hoveredIndex !== null && (
            <g>
              <line
                x1={hoveredX}
                y1={CHART_TOP}
                x2={hoveredX}
                y2={CHART_BOTTOM}
                className="stroke-outline"
                strokeWidth="1"
                strokeDasharray="3 3"
              />
              <circle
                cx={hoveredX}
                cy={getLatencyY(hoveredPoint.p95_ms)}
                r="4.5"
                className="fill-primary stroke-obsidian"
                strokeWidth="1.5"
              />
              <circle
                cx={hoveredX}
                cy={getCpuY(hoveredPoint.cpu_pct)}
                r="4.5"
                className="fill-degraded stroke-obsidian"
                strokeWidth="1.5"
              />
            </g>
          )}

          {series.map((pt, idx) => {
            const x = getX(idx, count);
            const sliceWidth = count > 1 ? CHART_WIDTH / (count - 1) : CHART_WIDTH;
            return (
              <rect
                key={`${pt.timestamp}-${idx}`}
                x={Math.max(CHART_LEFT, x - sliceWidth / 2)}
                y={CHART_TOP}
                width={sliceWidth}
                height={CHART_HEIGHT}
                fill="transparent"
                className="cursor-crosshair"
                onMouseEnter={() => setHoveredIndex(idx)}
              />
            );
          })}

          {labelIndices.map((idx, pos) => {
            const pt = series[idx];
            if (!pt) return null;
            const anchor =
              count === 1
                ? 'middle'
                : pos === 0
                ? 'start'
                : pos === labelIndices.length - 1
                ? 'end'
                : 'middle';
            return (
              <text
                key={`${pt.label}-${pos}`}
                x={getX(idx, count)}
                y="248"
                textAnchor={anchor}
                className="fill-on-surface-variant font-mono text-[11px]"
              >
                {pt.label}
              </text>
            );
          })}
        </svg>

        {hoveredPoint && hoveredIndex !== null && (
          <div
            className="pointer-events-none absolute top-4 z-10 bg-slate-card border border-outline rounded px-2.5 py-1.5 shadow-lg text-xs font-mono tabular-nums"
            style={{
              left: hoveredIndex > count / 2 ? 'auto' : '16px',
              right: hoveredIndex > count / 2 ? '16px' : 'auto',
            }}
          >
            <div className="text-on-surface-variant mb-1">{hoveredPoint.label} UTC</div>
            <div className="flex items-center gap-3">
              <span className="text-on-primary-container">p95: {hoveredPoint.p95_ms}ms</span>
              <span className="text-on-degraded-container">CPU: {hoveredPoint.cpu_pct}%</span>
              <span className="text-on-surface-variant">
                err: {hoveredPoint.error_count}/{hoveredPoint.req_count}
              </span>
            </div>
          </div>
        )}
      </div>
    </section>
  );
};
