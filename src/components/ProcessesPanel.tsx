import React from 'react';
import { Cpu } from 'lucide-react';
import type { ProcessMetric } from '../types/telemetry';

interface ProcessesPanelProps {
  processes: ProcessMetric[];
  highlightedProcessName?: string | null;
}

export const ProcessesPanel: React.FC<ProcessesPanelProps> = ({
  processes,
  highlightedProcessName,
}) => {
  return (
    <section className="bg-slate-card border border-outline-variant rounded-md p-gutter-lg flex flex-col gap-gutter-md">
      <header className="flex items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <Cpu className="w-4 h-4 text-on-surface-variant" aria-hidden="true" />
          <h2 className="font-headline text-headline-md text-on-surface">
            Running Processes
          </h2>
        </div>
        <span className="font-mono text-label-sm text-on-surface-variant tabular-nums">
          {processes.length} active
        </span>
      </header>

      {processes.length === 0 ? (
        <div className="bg-surface-container-low border border-outline-variant rounded p-gutter-md font-mono text-mono-sm text-on-surface-variant">
          Waiting for process metrics from /api/telemetry...
        </div>
      ) : (
        <div className="overflow-x-auto border border-outline-variant rounded bg-surface-container-low">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-outline-variant bg-surface-container text-on-surface-variant font-mono text-label-sm">
                <th className="py-2 px-3 font-medium">PID</th>
                <th className="py-2 px-3 font-medium">Process</th>
                <th className="py-2 px-3 font-medium">CPU %</th>
                <th className="py-2 px-3 font-medium">Mem %</th>
                <th className="py-2 px-3 font-medium">State</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-outline-variant font-mono text-mono-sm tabular-nums">
              {processes.map((proc) => {
                const isHigh = proc.cpu_pct >= 70;
                const isTarget =
                  highlightedProcessName &&
                  proc.name.toLowerCase() === highlightedProcessName.toLowerCase();

                return (
                  <tr
                    key={`${proc.pid}-${proc.name}`}
                    className={
                      isTarget
                        ? 'bg-critical-container/25'
                        : 'hover:bg-surface-container-high/30'
                    }
                  >
                    <td className="py-2 px-3 text-on-surface-variant">{proc.pid}</td>
                    <td className="py-2 px-3 text-on-surface font-medium">{proc.name}</td>
                    <td className="py-2 px-3">
                      <div className="flex items-center gap-2">
                        <span
                          className={
                            isHigh
                              ? 'text-on-critical-container'
                              : proc.cpu_pct >= 40
                              ? 'text-on-degraded-container'
                              : 'text-on-healthy-container'
                          }
                        >
                          {proc.cpu_pct.toFixed(1)}%
                        </span>
                        <div className="w-16 h-1.5 rounded-full bg-surface-container overflow-hidden border border-outline-variant">
                          <div
                            className={`h-full rounded-full ${
                              isHigh
                                ? 'bg-critical'
                                : proc.cpu_pct >= 40
                                ? 'bg-degraded'
                                : 'bg-healthy'
                            }`}
                            style={{ width: `${Math.min(100, Math.max(0, proc.cpu_pct))}%` }}
                          />
                        </div>
                      </div>
                    </td>
                    <td className="py-2 px-3 text-on-surface-variant">
                      {proc.mem_pct !== undefined ? `${proc.mem_pct.toFixed(1)}%` : '—'}
                    </td>
                    <td
                      className={`py-2 px-3 ${
                        isHigh ? 'text-on-critical-container' : 'text-on-surface-variant'
                      }`}
                    >
                      {proc.status ?? (isHigh ? 'high_cpu' : 'running')}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
};
