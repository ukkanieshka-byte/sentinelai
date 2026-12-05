import React from 'react';
import { Check, Hourglass, Circle, XCircle, Loader2 } from 'lucide-react';
import type { IncidentRecord, TimelineStage } from '../types/telemetry';

interface IncidentTimelineProps {
  activeIncident: IncidentRecord | null;
  pastIncidents: IncidentRecord[];
  selectedIncidentId: string | null;
  onSelectIncidentId: (id: string | null) => void;
}

const DEFAULT_STANDBY_STAGES: TimelineStage[] = [
  {
    id: 1,
    title: '1. Fault Detected',
    description: 'Monitors live TELEMETRY_DATA for latency > 500ms or error rate > 3%',
    timeLabel: 'Armed',
    status: 'queued',
  },
  {
    id: 2,
    title: '2. Gemini Root-Cause Investigation',
    description: 'Scrubs PII/secrets and diagnoses logs & process CPU table without guessing',
    timeLabel: '—',
    status: 'queued',
  },
  {
    id: 3,
    title: '3. Step A: RESTART_WORKER',
    description: "Dispatches { type: 'RESTART_WORKER' } and logs recovery action",
    timeLabel: '—',
    status: 'queued',
  },
  {
    id: 4,
    title: '4. 4s Re-Check & Step B Escalation',
    description: 'Waits 4s; if latency > 300ms runs 2nd Gemini RCA & KILL_PROCESS',
    timeLabel: '—',
    status: 'queued',
  },
  {
    id: 5,
    title: '5. Full Recovery Verified',
    description: 'Confirms latency <= 300ms and error rate <= 3%',
    timeLabel: '—',
    status: 'queued',
  },
];

export const IncidentTimeline: React.FC<IncidentTimelineProps> = ({
  activeIncident,
  pastIncidents,
  selectedIncidentId,
  onSelectIncidentId,
}) => {
  const allIncidents: IncidentRecord[] = [];
  if (activeIncident) allIncidents.push(activeIncident);
  for (const past of pastIncidents) {
    if (!allIncidents.some((i) => i.id === past.id)) {
      allIncidents.push(past);
    }
  }

  const displayedIncident =
    allIncidents.find((i) => i.id === selectedIncidentId) ?? activeIncident ?? null;

  const stages = displayedIncident?.timeline ?? DEFAULT_STANDBY_STAGES;

  return (
    <section className="bg-slate-card border border-outline-variant rounded-md p-gutter-lg flex flex-col gap-gutter-lg">
      <header className="flex flex-wrap items-center justify-between gap-gutter-md">
        <div className="flex flex-col gap-gutter-xs">
          <h2 className="font-headline text-headline-md text-on-surface">
            Autonomous Incident Lifecycle Timeline
          </h2>
          <p className="font-body text-body-sm text-on-surface-variant">
            End-to-end automated detection, redaction, safeguard gating, and 2-window verification
          </p>
        </div>

        {allIncidents.length > 0 ? (
          <label className="inline-flex items-center">
            <span className="sr-only">Inspect incident timeline</span>
            <select
              value={displayedIncident?.id ?? ''}
              onChange={(e) => onSelectIncidentId(e.target.value || null)}
              aria-label="Incident timeline selector"
              className="font-mono text-label-sm px-gutter-sm py-1 rounded bg-surface-container-low border border-outline-variant text-on-surface-variant hover:border-outline focus:border-primary focus:outline-none cursor-pointer"
            >
              {allIncidents.map((inc) => (
                <option key={inc.id} value={inc.id} className="bg-slate-card text-on-surface">
                  {inc.id} · {inc.status}
                </option>
              ))}
            </select>
          </label>
        ) : (
          <span className="font-mono text-label-sm px-gutter-sm py-0.5 rounded bg-surface-container-low border border-outline-variant text-on-surface-variant">
            STANDBY
          </span>
        )}
      </header>

      <ol className="flex flex-col gap-gutter-md">
        {stages.map((stage, index) => {
          const isLast = index === stages.length - 1;
          const isCompleted = stage.status === 'completed';
          const isActive = stage.status === 'active';
          const isPending = stage.status === 'pending';
          const isRejected = stage.status === 'rejected';

          const iconWrapClass = isCompleted
            ? 'bg-healthy-container border-healthy/40'
            : isActive
            ? 'bg-primary-container border-primary/40'
            : isPending
            ? 'bg-degraded-container border-degraded/40'
            : isRejected
            ? 'bg-critical-container border-critical/40'
            : 'bg-surface-container-high border-outline-variant';

          const titleClass =
            isCompleted || isPending || isActive || isRejected
              ? 'text-on-surface'
              : 'text-on-surface-variant';

          const descClass = isPending
            ? 'text-on-degraded-container'
            : isActive
            ? 'text-on-primary-container'
            : isRejected
            ? 'text-on-critical-container'
            : 'text-on-surface-variant';

          const timeClass = isPending
            ? 'text-on-degraded-container'
            : isActive
            ? 'text-on-primary-container'
            : isRejected
            ? 'text-on-critical-container'
            : 'text-on-surface-variant';

          return (
            <li key={stage.id} className="flex items-start gap-gutter-md">
              <div
                className={`w-6 h-6 rounded-full border flex items-center justify-center shrink-0 mt-0.5 ${iconWrapClass}`}
              >
                {isCompleted && (
                  <Check className="w-3.5 h-3.5 text-on-healthy-container" aria-hidden="true" />
                )}
                {isActive && (
                  <Loader2
                    className="w-3.5 h-3.5 text-on-primary-container animate-spin"
                    aria-hidden="true"
                  />
                )}
                {isPending && (
                  <Hourglass
                    className="w-3.5 h-3.5 text-on-degraded-container"
                    aria-hidden="true"
                  />
                )}
                {isRejected && (
                  <XCircle
                    className="w-3.5 h-3.5 text-on-critical-container"
                    aria-hidden="true"
                  />
                )}
                {!isCompleted && !isActive && !isPending && !isRejected && (
                  <Circle className="w-3 h-3 text-on-surface-variant" aria-hidden="true" />
                )}
              </div>

              <div
                className={`flex-1 flex flex-wrap items-baseline justify-between gap-gutter-sm ${
                  isLast ? '' : 'pb-gutter-md border-b border-outline-variant'
                }`}
              >
                <div className="flex flex-col gap-0.5">
                  <span className={`font-title text-title-sm ${titleClass}`}>{stage.title}</span>
                  <span className={`font-body text-body-sm ${descClass}`}>
                    {stage.description}
                  </span>
                </div>
                <span className={`font-mono text-mono-sm tabular-nums ${timeClass}`}>
                  {stage.timeLabel}
                </span>
              </div>
            </li>
          );
        })}
      </ol>
    </section>
  );
};
