import React from 'react';
import {
  Gauge,
  AlertCircle,
  Cpu,
  Terminal,
  TrendingUp,
  TrendingDown,
} from 'lucide-react';
import type { ConnectionMode, IncidentStatus, TelemetryMetrics } from '../types/telemetry';

interface KpiRowProps {
  metrics: TelemetryMetrics | null;
  incidentStatus: IncidentStatus;
  connectionMode: ConnectionMode;
}

export const KpiRow: React.FC<KpiRowProps> = ({
  metrics,
  incidentStatus,
  connectionMode,
}) => {
  const errRatePct =
    metrics && metrics.req_count > 0
      ? metrics.checkout_error_rate_pct ?? (metrics.error_count / metrics.req_count) * 100
      : metrics?.checkout_error_rate_pct ?? 0;

  const isLatencyBreach = (metrics?.p95_ms ?? 0) > 500;
  const isErrorBreach = errRatePct > 3;
  const isCpuBreach = (metrics?.cpu_pct ?? 0) > 80;

  const effectiveHealth: IncidentStatus = !metrics
    ? 'NOMINAL'
    : incidentStatus === 'RESOLVED' ||
      (!isLatencyBreach && !isErrorBreach && !isCpuBreach && metrics.health_ok)
    ? incidentStatus === 'RESOLVED'
      ? 'RESOLVED'
      : 'NOMINAL'
    : incidentStatus;

  const statusStyles = !metrics
    ? {
        pill: 'bg-surface-container-high text-on-surface-variant border-outline-variant',
        dot: 'bg-on-surface-variant',
        label: 'WAITING',
      }
    : effectiveHealth === 'NOMINAL' || effectiveHealth === 'RESOLVED'
    ? {
        pill: 'bg-healthy-container text-on-healthy-container border-healthy/30',
        dot: 'bg-healthy',
        label: 'HEALTHY',
      }
    : effectiveHealth === 'STUBBORN_FAULT' ||
      effectiveHealth === 'PARTIAL_RECOVERY' ||
      effectiveHealth === 'VERIFYING_RECOVERY'
    ? {
        pill: 'bg-degraded-container text-on-degraded-container border-degraded/30',
        dot: 'bg-degraded',
        label:
          effectiveHealth === 'VERIFYING_RECOVERY'
            ? 'VERIFYING'
            : effectiveHealth === 'STUBBORN_FAULT'
            ? 'STUBBORN FAULT'
            : 'PARTIAL RECOVERY',
      }
    : {
        pill: 'bg-critical-container text-on-critical-container border-critical/30',
        dot: 'bg-critical',
        label: effectiveHealth,
      };

  const cpuPct = metrics?.cpu_pct ?? 0;
  const memPct = metrics?.mem_pct ?? 0;

  const cpuTextClass = !metrics
    ? 'text-on-surface-variant'
    : cpuPct > 80
    ? 'text-on-critical-container'
    : cpuPct >= 60
    ? 'text-on-degraded-container'
    : 'text-on-healthy-container';

  const cpuBarClass =
    cpuPct > 80 ? 'bg-critical' : cpuPct >= 60 ? 'bg-degraded' : 'bg-healthy';

  const memTextClass = !metrics
    ? 'text-on-surface-variant'
    : memPct >= 85
    ? 'text-on-critical-container'
    : memPct >= 70
    ? 'text-on-degraded-container'
    : 'text-on-healthy-container';

  const memBarClass =
    memPct >= 85 ? 'bg-critical' : memPct >= 70 ? 'bg-degraded' : 'bg-healthy';

  const sourceLabel =
    connectionMode === 'bridge_live'
      ? 'iframe / BroadcastChannel'
      : connectionMode === 'remote_probe'
      ? 'Remote URL Probe'
      : connectionMode === 'connecting'
      ? 'Connecting...'
      : 'Standby';

  return (
    <section aria-label="Live Telemetry KPIs">
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-gutter-lg items-stretch">
        {/* KPI 1: Health Status */}
        <article className="bg-slate-card border border-outline-variant rounded-md p-gutter-lg flex flex-col justify-between gap-gutter-md h-full">
          <header className="flex items-center justify-between gap-gutter-sm">
            <h2 className="font-label text-label-md text-on-surface-variant">Health Status</h2>
            <span className="font-mono text-label-sm text-on-surface-variant">live</span>
          </header>
          <div className="flex flex-col gap-gutter-xs">
            <div className="flex items-center gap-gutter-sm">
              <span
                role="status"
                className={`inline-flex items-center gap-1.5 px-gutter-sm py-0.5 rounded-full border ${statusStyles.pill}`}
              >
                <span className={`w-1.5 h-1.5 rounded-full ${statusStyles.dot}`} />
                <span className="font-label text-label-sm uppercase tracking-wider">
                  {statusStyles.label}
                </span>
              </span>
            </div>
            <p className="font-mono text-mono-sm text-on-surface-variant mt-gutter-xs tabular-nums truncate">
              {metrics ? `health_ok=${String(metrics.health_ok)} • ${sourceLabel}` : 'Connect Target Service URL'}
            </p>
          </div>
        </article>

        {/* KPI 2: API Latency */}
        <article className="bg-slate-card border border-outline-variant rounded-md p-gutter-lg flex flex-col justify-between gap-gutter-md h-full">
          <header className="flex items-center justify-between gap-gutter-sm">
            <h2 className="font-label text-label-md text-on-surface-variant">API Latency (p95)</h2>
            <Gauge className="w-4 h-4 text-on-surface-variant" aria-hidden="true" />
          </header>
          <div className="flex flex-col gap-gutter-xs">
            <p className="font-mono text-mono-metric text-on-surface tabular-nums">
              {metrics ? `${Math.round(metrics.p95_ms)} ms` : '— ms'}
            </p>
            <p
              className={`font-mono text-mono-sm flex items-center gap-1 tabular-nums ${
                !metrics
                  ? 'text-on-surface-variant'
                  : isLatencyBreach
                  ? 'text-on-critical-container'
                  : (metrics.p95_ms ?? 0) > 300
                  ? 'text-on-degraded-container'
                  : 'text-on-healthy-container'
              }`}
            >
              {metrics ? (
                <>
                  {metrics.p95_ms > 300 ? (
                    <TrendingUp className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                  ) : (
                    <TrendingDown className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                  )}
                  <span>
                    p50 {Math.round(metrics.p50_ms)}ms •{' '}
                    {isLatencyBreach
                      ? '> 500ms breach'
                      : metrics.p95_ms > 300
                      ? '> 300ms elevated'
                      : '<= 300ms healthy'}
                  </span>
                </>
              ) : (
                <span>Incident threshold: 500ms</span>
              )}
            </p>
          </div>
        </article>

        {/* KPI 3: Error Rate */}
        <article className="bg-slate-card border border-outline-variant rounded-md p-gutter-lg flex flex-col justify-between gap-gutter-md h-full">
          <header className="flex items-center justify-between gap-gutter-sm">
            <h2 className="font-label text-label-md text-on-surface-variant">Error Rate</h2>
            <AlertCircle className="w-4 h-4 text-on-surface-variant" aria-hidden="true" />
          </header>
          <div className="flex flex-col gap-gutter-xs">
            <p
              className={`font-mono text-mono-metric tabular-nums ${
                !metrics
                  ? 'text-on-surface-variant'
                  : isErrorBreach
                  ? 'text-on-critical-container'
                  : errRatePct > 1
                  ? 'text-on-degraded-container'
                  : 'text-on-healthy-container'
              }`}
            >
              {metrics ? `${errRatePct.toFixed(2)}%` : '—%'}
            </p>
            <p className="font-mono text-mono-sm text-on-surface-variant tabular-nums">
              {metrics
                ? `${metrics.error_count.toLocaleString()} / ${metrics.req_count.toLocaleString()} req • limit 3%`
                : 'Incident threshold: 3.00%'}
            </p>
          </div>
        </article>

        {/* KPI 4: System Resources */}
        <article className="bg-slate-card border border-outline-variant rounded-md p-gutter-lg flex flex-col justify-between gap-gutter-md h-full">
          <header className="flex items-center justify-between gap-gutter-sm">
            <h2 className="font-label text-label-md text-on-surface-variant">System Resources</h2>
            <Cpu className="w-4 h-4 text-on-surface-variant" aria-hidden="true" />
          </header>
          <div className="flex flex-col gap-gutter-sm">
            <div className="flex flex-col gap-gutter-xs">
              <div className="flex items-center justify-between">
                <span className="font-mono text-label-sm text-on-surface-variant">cpu_pct</span>
                <span className={`font-mono text-mono-sm tabular-nums ${cpuTextClass}`}>
                  {metrics ? `${cpuPct.toFixed(1)}%` : '—%'}
                </span>
              </div>
              <div className="w-full h-1.5 rounded-full bg-surface-container-low overflow-hidden border border-outline-variant">
                <div
                  className={`h-full rounded-full transition-all duration-300 ${cpuBarClass}`}
                  style={{ width: `${Math.min(100, Math.max(0, cpuPct))}%` }}
                />
              </div>
            </div>
            <div className="flex flex-col gap-gutter-xs">
              <div className="flex items-center justify-between">
                <span className="font-mono text-label-sm text-on-surface-variant">mem_pct</span>
                <span className={`font-mono text-mono-sm tabular-nums ${memTextClass}`}>
                  {metrics ? `${memPct.toFixed(1)}%` : '—%'}
                </span>
              </div>
              <div className="w-full h-1.5 rounded-full bg-surface-container-low overflow-hidden border border-outline-variant">
                <div
                  className={`h-full rounded-full transition-all duration-300 ${memBarClass}`}
                  style={{ width: `${Math.min(100, Math.max(0, memPct))}%` }}
                />
              </div>
            </div>
          </div>
        </article>

        {/* KPI 5: Top Process */}
        <article className="bg-slate-card border border-outline-variant rounded-md p-gutter-lg flex flex-col justify-between gap-gutter-md h-full">
          <header className="flex items-center justify-between gap-gutter-sm">
            <h2 className="font-label text-label-md text-on-surface-variant">Top Process</h2>
            <Terminal className="w-4 h-4 text-on-surface-variant" aria-hidden="true" />
          </header>
          <div className="flex flex-col gap-gutter-xs">
            <p className="font-mono text-mono-md text-on-surface tabular-nums">
              {metrics
                ? `${metrics.top_process.name} (PID ${metrics.top_process.pid}) • ${metrics.top_process.cpu_pct.toFixed(1)}%`
                : 'No process telemetry'}
            </p>
            <p className="font-mono text-mono-sm text-on-surface-variant tabular-nums">
              {metrics
                ? metrics.top_process.rss_gb
                  ? `RSS ${metrics.top_process.rss_gb} • ${metrics.top_process.threads ?? 8} threads`
                  : 'Monitored via live process table'
                : 'Waiting for TELEMETRY_DATA'}
            </p>
          </div>
        </article>
      </div>
    </section>
  );
};
