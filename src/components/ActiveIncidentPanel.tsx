import React from 'react';
import {
  Brain,
  Scale,
  ShieldCheck,
  Radar,
  CheckCircle2,
  Sparkles,
  Loader2,
  AlertTriangle,
  RotateCw,
  Skull,
} from 'lucide-react';
import type { IncidentRecord, ProcessedLogItem } from '../types/telemetry';

interface ActiveIncidentPanelProps {
  incident: IncidentRecord | null;
  logs: ProcessedLogItem[];
  mttrFormatted: string;
  isRedacted: boolean;
  onToggleRedacted: () => void;
  autoRecoverEnabled: boolean;
  onToggleAutoRecover: () => void;
  reverifyCountdownSec: number | null;
  onRunGeminiRca: (incidentId: string) => void;
  onTriggerStepA: (incidentId: string) => void;
  onTriggerStepB: (incidentId: string, processName: string) => void;
  onReject: (incidentId: string) => void;
  isActionSubmitting: boolean;
  actionError: string | null;
}

function highlightMessageTokens(message: string, isRedacted: boolean) {
  const regex = /(\[REDACTED_EMAIL\]|\[REDACTED_IP\]|\[REDACTED_SECRET\])/g;
  if (isRedacted) {
    const parts = message.split(regex);
    return parts.map((part, idx) => {
      if (
        part === '[REDACTED_EMAIL]' ||
        part === '[REDACTED_IP]' ||
        part === '[REDACTED_SECRET]'
      ) {
        return (
          <span key={idx} className="text-on-healthy-container">
            {part}
          </span>
        );
      }
      return <React.Fragment key={idx}>{part}</React.Fragment>;
    });
  }
  return message;
}

export const ActiveIncidentPanel: React.FC<ActiveIncidentPanelProps> = ({
  incident,
  logs,
  mttrFormatted,
  isRedacted,
  onToggleRedacted,
  autoRecoverEnabled,
  onToggleAutoRecover,
  reverifyCountdownSec,
  onRunGeminiRca,
  onTriggerStepA,
  onTriggerStepB,
  onReject,
  isActionSubmitting,
  actionError,
}) => {
  const status = incident?.status ?? 'NOMINAL';
  const severityStyles =
    status === 'RESOLVED' || status === 'NOMINAL'
      ? {
          pill: 'bg-healthy-container text-on-healthy-container border-healthy/30',
          dot: 'bg-healthy',
          label: status === 'RESOLVED' ? 'VERIFIED & RESOLVED' : 'NOMINAL',
        }
      : status === 'STUBBORN_FAULT' ||
        status === 'PARTIAL_RECOVERY' ||
        status === 'VERIFYING_RECOVERY'
      ? {
          pill: 'bg-degraded-container text-on-degraded-container border-degraded/30',
          dot: 'bg-degraded',
          label:
            status === 'STUBBORN_FAULT'
              ? 'STUBBORN FAULT'
              : status === 'VERIFYING_RECOVERY'
              ? 'VERIFYING RECOVERY'
              : 'PARTIAL RECOVERY',
        }
      : {
          pill: 'bg-critical-container text-on-critical-container border-critical/30',
          dot: 'bg-critical',
          label: status,
        };

  const safeguardState = incident?.safeguardState ?? 'idle';
  const isIncidentOpen =
    Boolean(incident) && status !== 'RESOLVED' && status !== 'ESCALATED';

  const canExecuteStepA =
    isIncidentOpen &&
    incident?.recoveryPhase === 'initial' &&
    incident?.rcaStatus !== 'analyzing' &&
    !isActionSubmitting;

  const canExecuteStepB =
    isIncidentOpen &&
    (status === 'STUBBORN_FAULT' || safeguardState === 'escalated_kill_prompt') &&
    incident?.rcaStatus !== 'analyzing' &&
    !isActionSubmitting;

  const targetKillProcess = incident?.rca?.stuck_process || 'sync-agent';

  const safeguardPill =
    safeguardState === 'verified'
      ? {
          text: 'Full Recovery Verified',
          cls: 'bg-healthy-container text-on-healthy-container border-healthy/30',
        }
      : safeguardState === 'reverify_wait' || safeguardState === 'restarting_worker'
      ? {
          text:
            reverifyCountdownSec !== null
              ? `Wait ${reverifyCountdownSec}s Re-Check`
              : 'Step A: RESTART_WORKER',
          cls: 'bg-primary-container text-on-primary-container border-primary/30',
        }
      : safeguardState === 'escalated_kill_prompt' || safeguardState === 'killing_process'
      ? {
          text: 'Step B: KILL_PROCESS Ready',
          cls: 'bg-degraded-container text-on-degraded-container border-degraded/30',
        }
      : safeguardState === 'rejected'
      ? {
          text: 'Escalated',
          cls: 'bg-critical-container text-on-critical-container border-critical/30',
        }
      : isIncidentOpen
      ? {
          text: incident?.rcaStatus === 'analyzing' ? 'Gemini Investigating' : 'Step A Ready',
          cls: 'bg-degraded-container text-on-degraded-container border-degraded/30',
        }
      : {
          text: 'Standby',
          cls: 'bg-surface-container-high text-on-surface-variant border-outline-variant',
        };

  return (
    <aside className="lg:col-span-5 flex flex-col gap-gutter-xl">
      <section className="bg-slate-card border border-outline-variant rounded-md p-gutter-lg flex flex-col gap-gutter-lg">
        {/* Header */}
        <header className="flex flex-wrap items-center justify-between gap-gutter-sm pb-gutter-md border-b border-outline-variant">
          <div className="flex items-center gap-gutter-sm">
            <span
              role="status"
              className={`inline-flex items-center gap-1.5 px-gutter-sm py-0.5 rounded-full border ${severityStyles.pill}`}
            >
              <span className={`w-1.5 h-1.5 rounded-full ${severityStyles.dot}`} />
              <span className="font-label text-label-sm uppercase tracking-wider">
                {severityStyles.label}
              </span>
            </span>
            <span
              role="status"
              className="inline-flex items-center px-gutter-sm py-0.5 rounded-full bg-surface-container-high text-on-surface border border-outline-variant tabular-nums"
            >
              <span className="font-mono text-label-sm">
                {incident ? `${incident.groupedAlerts} grouped alerts` : '0 active alerts'}
              </span>
            </span>
          </div>
          <div className="flex items-center gap-gutter-xs bg-surface-container-low border border-outline-variant rounded px-gutter-sm py-1">
            <span className="font-label text-label-sm text-on-surface-variant">MTTR</span>
            <span className="font-mono text-mono-md text-on-surface tabular-nums">
              {mttrFormatted}
            </span>
          </div>
        </header>

        {/* Gemini Root Cause Diagnosis */}
        <div className="flex flex-col gap-gutter-md">
          <div className="flex flex-wrap items-center justify-between gap-gutter-sm">
            <div className="flex items-center gap-gutter-xs">
              <Brain className="w-[18px] h-[18px] text-on-primary-container" aria-hidden="true" />
              <h2 className="font-title text-title-sm text-on-surface">
                Gemini Root Cause Analysis
              </h2>
            </div>

            <label className="inline-flex items-center gap-gutter-sm cursor-pointer">
              <span
                className={`font-mono text-label-sm ${
                  isRedacted ? 'text-on-healthy-container' : 'text-on-degraded-container'
                }`}
              >
                {isRedacted ? 'Redacted Logs' : 'Raw Logs'}
              </span>
              <button
                type="button"
                role="switch"
                aria-checked={isRedacted}
                aria-label="Toggle Raw vs. Redacted Logs"
                onClick={onToggleRedacted}
                className={`relative inline-flex items-center h-5 w-9 shrink-0 cursor-pointer rounded-full border transition-colors duration-state-change ease-state-change ${
                  isRedacted
                    ? 'border-primary bg-primary'
                    : 'border-outline bg-surface-container-high'
                }`}
              >
                <span
                  className={`pointer-events-none inline-block h-4 w-4 rounded-full bg-on-primary transition-transform duration-state-change ease-state-change ${
                    isRedacted ? 'translate-x-4' : 'translate-x-0.5'
                  }`}
                />
              </button>
            </label>
          </div>

          {!incident ? (
            <p className="font-body text-body-md text-on-surface-variant leading-relaxed">
              Armed for live fault detection on{' '}
              <code className="font-mono text-mono-sm text-on-surface">TELEMETRY_DATA</code>.
              Automatically triggers unbiased{' '}
              <code className="font-mono text-mono-sm text-on-surface">gemini-2.5-flash</code>{' '}
              root-cause analysis when{' '}
              <code className="font-mono text-mono-sm text-on-surface">latency &gt; 500ms</code> or{' '}
              <code className="font-mono text-mono-sm text-on-surface">error_rate &gt; 3%</code>.
            </p>
          ) : incident.rcaStatus === 'analyzing' ? (
            <div className="flex items-center gap-gutter-sm bg-primary-container/30 border border-primary/30 rounded p-gutter-md">
              <Loader2
                className="w-4 h-4 text-on-primary-container animate-spin shrink-0"
                aria-hidden="true"
              />
              <span className="font-mono text-mono-sm text-on-primary-container">
                {incident.status === 'STUBBORN_FAULT'
                  ? 'Latency still > 300ms — running 2nd Gemini analysis on process CPU list...'
                  : 'Analyzing live logs & process CPU table with gemini-2.5-flash...'}
              </span>
            </div>
          ) : incident.rca ? (
            <div className="flex flex-col gap-gutter-sm">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-mono text-label-sm text-on-surface-variant">
                  {incident.id} · Pass #{incident.rca.passNumber} · Culprit:{' '}
                  <span className="text-on-critical-container font-medium">
                    {incident.rca.stuck_process}
                    {incident.rca.target_pid ? ` (PID ${incident.rca.target_pid})` : ''}
                  </span>
                </span>
                <span className="font-mono text-label-sm text-on-primary-container tabular-nums">
                  {incident.rca.confidence_score}% confidence
                </span>
              </div>
              <p className="font-body text-body-md text-on-surface leading-relaxed text-pretty">
                {incident.rca.root_cause}
              </p>
              {incident.rca.evidence.length > 0 && (
                <ul className="flex flex-col gap-1 pl-4 list-disc font-mono text-mono-sm text-on-surface-variant">
                  {incident.rca.evidence.map((item, idx) => (
                    <li key={idx}>{item}</li>
                  ))}
                </ul>
              )}
            </div>
          ) : null}

          {incident?.rcaError && (
            <div
              role="alert"
              className="flex items-start gap-gutter-sm bg-critical-container/50 border border-critical/40 rounded px-gutter-md py-gutter-sm"
            >
              <AlertTriangle
                className="w-4 h-4 text-on-critical-container shrink-0 mt-0.5"
                aria-hidden="true"
              />
              <span className="font-mono text-mono-sm text-on-critical-container">
                {incident.rcaError}
              </span>
            </div>
          )}

          {/* Evidence & Log Stream Well */}
          <div className="bg-surface-container-low border border-outline-variant rounded p-gutter-md flex flex-col gap-gutter-xs overflow-x-auto">
            <div className="flex items-center justify-between pb-gutter-xs border-b border-outline-variant mb-gutter-xs gap-2">
              <span className="font-mono text-label-sm text-on-surface-variant">
                Live Service Log Stream
              </span>
              <div className="flex items-center gap-gutter-md">
                {incident && (
                  <button
                    type="button"
                    onClick={() => onRunGeminiRca(incident.id)}
                    disabled={incident.rcaStatus === 'analyzing'}
                    className="inline-flex items-center gap-1 font-mono text-label-sm text-on-primary-container hover:text-on-surface transition-colors cursor-pointer disabled:opacity-50 whitespace-nowrap"
                  >
                    <Sparkles className="w-3 h-3" aria-hidden="true" />
                    <span>Re-run Gemini RCA</span>
                  </button>
                )}
                <span
                  className={`font-mono text-label-sm whitespace-nowrap ${
                    isRedacted ? 'text-on-healthy-container' : 'text-on-degraded-container'
                  }`}
                >
                  {isRedacted ? 'PII Scrubbed' : 'Unredacted View'}
                </span>
              </div>
            </div>
            <pre className="font-mono text-mono-sm text-on-surface-variant leading-relaxed whitespace-pre-wrap max-h-40 overflow-y-auto">
              {logs.length === 0 ? (
                <span>No log lines received yet.</span>
              ) : (
                logs.slice(-6).map((entry, idx) => {
                  const levelColor =
                    entry.level === 'ERR'
                      ? 'text-on-critical-container'
                      : entry.level === 'WRN'
                      ? 'text-on-degraded-container'
                      : 'text-on-primary-container';
                  const msg = isRedacted ? entry.redactedMessage : entry.rawMessage;
                  return (
                    <React.Fragment key={idx}>
                      <span className={levelColor}>
                        {entry.ts} {entry.level}
                      </span>{' '}
                      {highlightMessageTokens(msg, isRedacted)}
                      {idx < Math.min(logs.length, 6) - 1 ? '\n' : ''}
                    </React.Fragment>
                  );
                })
              )}
            </pre>
          </div>
        </div>

        {/* Two-Stage Autonomous Recovery Panel */}
        <div className="bg-surface-container-low border border-outline rounded-md p-gutter-md flex flex-col gap-gutter-md">
          <header className="flex flex-wrap items-center justify-between gap-gutter-sm">
            <div className="flex items-center gap-gutter-xs">
              <Scale className="w-4 h-4 text-on-degraded-container" aria-hidden="true" />
              <h3 className="font-title text-title-sm text-on-surface">
                Two-Stage Autonomous Recovery
              </h3>
            </div>
            <span
              className={`font-label text-label-sm px-gutter-sm py-0.5 rounded-full border whitespace-nowrap ${safeguardPill.cls}`}
            >
              {safeguardPill.text}
            </span>
          </header>

          {/* Auto-Recovery Switch */}
          <div className="flex flex-wrap items-center justify-between gap-gutter-sm bg-slate-card border border-outline-variant rounded px-gutter-md py-gutter-sm">
            <div className="flex flex-col">
              <span className="font-title text-title-sm text-on-surface">
                Autonomous Recovery Loop
              </span>
              <span className="font-body text-body-sm text-on-surface-variant">
                Step A: RESTART_WORKER → Wait 4s → Step B: 2nd RCA &amp; KILL_PROCESS if &gt;300ms
              </span>
            </div>
            <button
              type="button"
              role="switch"
              aria-checked={autoRecoverEnabled}
              aria-label="Toggle Autonomous Recovery Loop"
              onClick={onToggleAutoRecover}
              className={`relative inline-flex items-center h-5 w-9 shrink-0 cursor-pointer rounded-full border transition-colors duration-state-change ease-state-change ${
                autoRecoverEnabled
                  ? 'border-primary bg-primary'
                  : 'border-outline bg-surface-container-high'
              }`}
            >
              <span
                className={`pointer-events-none inline-block h-4 w-4 rounded-full bg-on-primary transition-transform duration-state-change ease-state-change ${
                  autoRecoverEnabled ? 'translate-x-4' : 'translate-x-0.5'
                }`}
              />
            </button>
          </div>

          {/* Recovery Action Logs */}
          {incident && incident.actionLogs.length > 0 && (
            <div className="bg-obsidian border border-outline-variant rounded p-gutter-sm flex flex-col gap-1">
              <span className="font-mono text-label-sm text-on-surface-variant">
                Recovery Action Log
              </span>
              <pre className="font-mono text-mono-sm text-on-primary-container leading-relaxed whitespace-pre-wrap max-h-28 overflow-y-auto">
                {incident.actionLogs.join('\n')}
              </pre>
            </div>
          )}

          {actionError && (
            <div
              role="alert"
              className="font-mono text-mono-sm text-on-critical-container bg-critical-container/40 border border-critical/40 rounded px-3 py-2"
            >
              {actionError}
            </div>
          )}

          {/* Action Buttons */}
          <footer className="flex flex-wrap items-center gap-gutter-sm">
            {canExecuteStepB ? (
              <button
                type="button"
                disabled={!canExecuteStepB}
                onClick={() => incident && onTriggerStepB(incident.id, targetKillProcess)}
                className="flex-1 inline-flex items-center justify-center gap-gutter-sm px-gutter-lg py-gutter-sm rounded border bg-critical text-on-critical border-critical hover:bg-critical/90 transition-colors cursor-pointer whitespace-nowrap"
              >
                <Skull className="w-4 h-4 shrink-0" aria-hidden="true" />
                <span className="font-label text-label-lg">
                  Step B: KILL_PROCESS ({targetKillProcess})
                </span>
              </button>
            ) : (
              <button
                type="button"
                disabled={!canExecuteStepA}
                onClick={() => incident && onTriggerStepA(incident.id)}
                className={`flex-1 inline-flex items-center justify-center gap-gutter-sm px-gutter-lg py-gutter-sm rounded border transition-colors duration-state-change ease-state-change whitespace-nowrap ${
                  !canExecuteStepA
                    ? 'bg-surface-container-high text-on-surface-variant border-outline-variant opacity-60 cursor-not-allowed'
                    : 'bg-primary text-on-primary border-primary hover:bg-primary/90 cursor-pointer'
                }`}
              >
                <RotateCw className="w-4 h-4 shrink-0" aria-hidden="true" />
                <span className="font-label text-label-lg">
                  {safeguardState === 'verified'
                    ? 'Full Recovery Verified'
                    : safeguardState === 'reverify_wait'
                    ? `Waiting ${reverifyCountdownSec ?? 4}s Re-Check...`
                    : 'Step A: RESTART_WORKER'}
                </span>
              </button>
            )}

            <button
              type="button"
              disabled={!isIncidentOpen || isActionSubmitting}
              onClick={() => incident && onReject(incident.id)}
              className="inline-flex items-center justify-center gap-gutter-sm px-gutter-lg py-gutter-sm rounded bg-surface-container-high text-on-surface border border-outline hover:border-on-surface-variant focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-outline transition-colors duration-state-change ease-state-change cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed whitespace-nowrap"
            >
              <span className="font-label text-label-lg">Escalate</span>
            </button>
          </footer>

          {/* Post-Recovery Verification Loop Box */}
          <div
            className={`border rounded p-gutter-md flex items-start gap-gutter-sm ${
              safeguardState === 'verified'
                ? 'bg-healthy-container/40 border-healthy/40'
                : safeguardState === 'escalated_kill_prompt' || safeguardState === 'rejected'
                ? 'bg-critical-container/30 border-critical/30'
                : safeguardState === 'reverify_wait'
                ? 'bg-primary-container/30 border-primary/40'
                : 'bg-slate-card border-outline-variant'
            }`}
          >
            {safeguardState === 'verified' ? (
              <CheckCircle2
                className="w-[18px] h-[18px] text-on-healthy-container mt-0.5 shrink-0"
                aria-hidden="true"
              />
            ) : safeguardState === 'reverify_wait' ? (
              <Loader2
                className="w-[18px] h-[18px] text-on-primary-container mt-0.5 shrink-0 animate-spin"
                aria-hidden="true"
              />
            ) : safeguardState === 'escalated_kill_prompt' ? (
              <ShieldCheck
                className="w-[18px] h-[18px] text-on-critical-container mt-0.5 shrink-0"
                aria-hidden="true"
              />
            ) : (
              <Radar
                className="w-[18px] h-[18px] text-on-surface-variant mt-0.5 shrink-0"
                aria-hidden="true"
              />
            )}

            <div className="flex flex-col gap-0.5">
              <span
                className={`font-label text-label-md ${
                  safeguardState === 'verified'
                    ? 'text-on-healthy-container'
                    : safeguardState === 'escalated_kill_prompt' || safeguardState === 'rejected'
                    ? 'text-on-critical-container'
                    : 'text-on-surface'
                }`}
              >
                {safeguardState === 'verified'
                  ? 'Full Recovery Verified (<= 300ms)'
                  : safeguardState === 'reverify_wait'
                  ? `Step A Sent — Re-checking TELEMETRY_DATA in ${reverifyCountdownSec ?? 4}s...`
                  : safeguardState === 'escalated_kill_prompt'
                  ? `Stubborn Fault (>300ms): Pass #2 targeting ${targetKillProcess}`
                  : safeguardState === 'rejected'
                  ? 'Remediation Halted: Escalated to On-Call'
                  : 'Two-Stage Recovery Verifier: Armed'}
              </span>
              <span className="font-body text-body-sm text-on-surface-variant">
                {safeguardState === 'verified'
                  ? 'Latency confirmed <= 300ms and error rate <= 3%; incident resolved.'
                  : safeguardState === 'reverify_wait'
                  ? 'Sent { type: "RESTART_WORKER" }. Waiting 4 seconds to verify whether latency drops <= 300ms.'
                  : safeguardState === 'escalated_kill_prompt'
                  ? `Latency remained > 300ms after worker restart. Dispatching { type: "KILL_PROCESS", name: "${targetKillProcess}" }.`
                  : 'Triggers Step A (RESTART_WORKER), waits 4s, and escalates to 2nd Gemini RCA + KILL_PROCESS if latency remains > 300ms.'}
              </span>
            </div>
          </div>
        </div>
      </section>
    </aside>
  );
};
