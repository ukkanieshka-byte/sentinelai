import React, { useState } from 'react';
import { Copy, Check, Cpu, ShieldCheck, Sparkles, Activity } from 'lucide-react';
import type { EvaluationMetrics } from '../types/telemetry';

interface EvaluationArchitectureViewProps {
  evaluation: EvaluationMetrics;
}

export const EvaluationArchitectureView: React.FC<EvaluationArchitectureViewProps> = ({
  evaluation,
}) => {
  const [copied, setCopied] = useState(false);

  const origin =
    typeof window !== 'undefined' ? window.location.origin : 'http://localhost:3000';

  const curlSnippet = `curl -X POST ${origin}/api/telemetry \\
  -H "Content-Type: application/json" \\
  -H "X-Sentinel-Key: dev-sentinel-key" \\
  -d '{
    "service": "shopdemo",
    "component": "api-worker",
    "timestamp": "'$(date -u +%Y-%m-%dT%H:%M:%SZ)'",
    "window_sec": 5,
    "metrics": {
      "req_count": 400,
      "error_count": 32,
      "p50_ms": 180,
      "p95_ms": 945,
      "cpu_pct": 91.4,
      "mem_pct": 76.2,
      "health_ok": false,
      "top_process": { "name": "report-worker", "pid": 12389, "cpu_pct": 94.8 }
    },
    "logs": [
      { "ts": "05:14:02", "level": "ERR", "message": "user=ops@acme.io client=10.24.18.92 token=sk_live_98a7f1 status=503" }
    ]
  }'`;

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(curlSnippet);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    } catch {
      // Clipboard blocked
    }
  };

  return (
    <section className="flex flex-col gap-gutter-xl">
      {/* AI Evaluation Metrics */}
      <div className="bg-slate-card border border-outline-variant rounded-md p-gutter-lg flex flex-col gap-gutter-lg">
        <header className="flex flex-col gap-gutter-xs">
          <h2 className="font-headline text-headline-md text-on-surface">
            AI Evaluation &amp; Reliability Metrics
          </h2>
          <p className="font-body text-body-sm text-on-surface-variant">
            Live telemetry from server-side gemini-2.5-flash structured JSON diagnostics, PII
            redaction, and closed-loop verification
          </p>
        </header>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-6 gap-gutter-lg">
          <article className="bg-surface-container-low border border-outline-variant rounded p-gutter-md flex flex-col justify-between gap-2">
            <span className="font-label text-label-md text-on-surface-variant">
              Schema Validity Rate
            </span>
            <span className="font-mono text-mono-metric text-on-healthy-container tabular-nums">
              {evaluation.schemaValidityRate.toFixed(1)}%
            </span>
            <span className="font-mono text-label-sm text-on-surface-variant tabular-nums">
              {evaluation.validSchemaCount} / {evaluation.totalRcaRuns} valid JSON
            </span>
          </article>

          <article className="bg-surface-container-low border border-outline-variant rounded p-gutter-md flex flex-col justify-between gap-2">
            <span className="font-label text-label-md text-on-surface-variant">
              Mean Confidence
            </span>
            <span className="font-mono text-mono-metric text-on-primary-container tabular-nums">
              {evaluation.totalRcaRuns > 0 ? `${evaluation.avgConfidenceScore}%` : '—'}
            </span>
            <span className="font-mono text-label-sm text-on-surface-variant">
              gemini-2.5-flash score
            </span>
          </article>

          <article className="bg-surface-container-low border border-outline-variant rounded p-gutter-md flex flex-col justify-between gap-2">
            <span className="font-label text-label-md text-on-surface-variant">
              Mean RCA Latency
            </span>
            <span className="font-mono text-mono-metric text-on-surface tabular-nums">
              {evaluation.totalRcaRuns > 0 ? `${evaluation.avgRcaLatencyMs} ms` : '— ms'}
            </span>
            <span className="font-mono text-label-sm text-on-surface-variant">
              End-to-end API RTT
            </span>
          </article>

          <article className="bg-surface-container-low border border-outline-variant rounded p-gutter-md flex flex-col justify-between gap-2">
            <span className="font-label text-label-md text-on-surface-variant">
              PII Tokens Scrubbed
            </span>
            <span className="font-mono text-mono-metric text-on-healthy-container tabular-nums">
              {evaluation.totalPiiTokensRedacted}
            </span>
            <span className="font-mono text-label-sm text-on-surface-variant">
              Email, IPv4 &amp; secrets
            </span>
          </article>

          <article className="bg-surface-container-low border border-outline-variant rounded p-gutter-md flex flex-col justify-between gap-2">
            <span className="font-label text-label-md text-on-surface-variant">
              Resolved Incidents
            </span>
            <span className="font-mono text-mono-metric text-on-healthy-container tabular-nums">
              {evaluation.resolvedIncidentsCount}
            </span>
            <span className="font-mono text-label-sm text-on-surface-variant">
              2-window verified
            </span>
          </article>

          <article className="bg-surface-container-low border border-outline-variant rounded p-gutter-md flex flex-col justify-between gap-2">
            <span className="font-label text-label-md text-on-surface-variant">
              Partial Recoveries
            </span>
            <span className="font-mono text-mono-metric text-on-degraded-container tabular-nums">
              {evaluation.partialRecoveryCount}
            </span>
            <span className="font-mono text-label-sm text-on-surface-variant">
              Auto re-run Gemini RCA
            </span>
          </article>
        </div>
      </div>

      {/* Cloud Architecture Summary & SDK Contract */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-gutter-xl items-start">
        <section className="lg:col-span-6 bg-slate-card border border-outline-variant rounded-md p-gutter-lg flex flex-col gap-gutter-lg">
          <header className="flex flex-col gap-gutter-xs">
            <h2 className="font-headline text-headline-md text-on-surface">
              Autonomous Control Plane Architecture
            </h2>
            <p className="font-body text-body-sm text-on-surface-variant">
              Closed-loop observability pipeline with privacy-first log scrubbing and human gating
            </p>
          </header>

          <ol className="grid grid-cols-1 sm:grid-cols-2 gap-gutter-md">
            <li className="bg-surface-container-low border border-outline-variant rounded p-gutter-md flex flex-col gap-2">
              <div className="flex items-center gap-2 text-on-primary-container font-title text-title-sm">
                <Activity className="w-4 h-4 shrink-0" aria-hidden="true" />
                <span>1. Live Bridge &amp; Anomaly Gate</span>
              </div>
              <p className="font-body text-body-sm text-on-surface-variant">
                Polls <code className="font-mono text-mono-sm text-on-surface">GET_TELEMETRY</code>{' '}
                via iframe + BroadcastChannel (with 4s Remote URL Probe fallback). Flags incident if
                latency &gt; 500ms or error rate &gt; 3%.
              </p>
            </li>

            <li className="bg-surface-container-low border border-outline-variant rounded p-gutter-md flex flex-col gap-2">
              <div className="flex items-center gap-2 text-on-healthy-container font-title text-title-sm">
                <ShieldCheck className="w-4 h-4 shrink-0" aria-hidden="true" />
                <span>2. Regex PII &amp; Secret Scrubber</span>
              </div>
              <p className="font-body text-body-sm text-on-surface-variant">
                Masks emails, IPv4 addresses, Bearer tokens, JWTs, and API keys before any payload
                leaves the control plane for LLM analysis.
              </p>
            </li>

            <li className="bg-surface-container-low border border-outline-variant rounded p-gutter-md flex flex-col gap-2">
              <div className="flex items-center gap-2 text-on-primary-container font-title text-title-sm">
                <Sparkles className="w-4 h-4 shrink-0" aria-hidden="true" />
                <span>3. Unbiased Gemini Root-Cause RCA</span>
              </div>
              <p className="font-body text-body-sm text-on-surface-variant">
                Server-side <code className="font-mono text-mono-sm text-on-surface">@google/genai</code>{' '}
                diagnoses live logs and process CPU metrics without assuming fault names.
              </p>
            </li>

            <li className="bg-surface-container-low border border-outline-variant rounded p-gutter-md flex flex-col gap-2">
              <div className="flex items-center gap-2 text-on-degraded-container font-title text-title-sm">
                <Cpu className="w-4 h-4 shrink-0" aria-hidden="true" />
                <span>4. Two-Stage Autonomous Recovery</span>
              </div>
              <p className="font-body text-body-sm text-on-surface-variant">
                Step A sends <code className="font-mono text-mono-sm text-on-surface">RESTART_WORKER</code>,
                waits 4s, and if latency &gt; 300ms runs Pass #2 RCA and sends{' '}
                <code className="font-mono text-mono-sm text-on-surface">KILL_PROCESS</code>.
              </p>
            </li>
          </ol>
        </section>

        <section className="lg:col-span-6 bg-slate-card border border-outline-variant rounded-md p-gutter-lg flex flex-col gap-gutter-md">
          <header className="flex items-center justify-between gap-2">
            <div className="flex flex-col gap-gutter-xs">
              <h2 className="font-headline text-headline-md text-on-surface">
                Python SDK &amp; Telemetry Contract
              </h2>
              <p className="font-body text-body-sm text-on-surface-variant">
                Point your local service or Python SDK agent to these live endpoints
              </p>
            </div>
            <button
              type="button"
              onClick={handleCopy}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-surface-container-high border border-outline text-on-surface font-mono text-label-sm hover:border-on-surface-variant cursor-pointer"
            >
              {copied ? (
                <Check className="w-3.5 h-3.5 text-on-healthy-container" aria-hidden="true" />
              ) : (
                <Copy className="w-3.5 h-3.5" aria-hidden="true" />
              )}
              <span>{copied ? 'Copied' : 'Copy cURL'}</span>
            </button>
          </header>

          <pre className="bg-surface-container-low border border-outline-variant rounded p-gutter-md font-mono text-mono-sm text-on-surface-variant overflow-x-auto leading-relaxed">
            {curlSnippet}
          </pre>
        </section>
      </div>
    </section>
  );
};
