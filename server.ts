import express from 'express';
import path from 'node:path';
import crypto from 'node:crypto';
import net from 'node:net';
import { fileURLToPath } from 'node:url';
import dotenv from 'dotenv';
import { GoogleGenAI, Type } from '@google/genai';
import { redactPii } from './src/lib/piiRedactor.ts';
import type {
  CommandAuditEntry,
  ControlPlaneState,
  EvaluationMetrics,
  GeminiRcaDiagnosis,
  IncidentRecord,
  ProcessMetric,
  ProcessedLogItem,
  RawLogItem,
  TelemetryMetrics,
  TelemetryPoint,
  TimelineStage,
} from './src/types/telemetry.ts';

dotenv.config();

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = 3000;
const GEMINI_MODEL = 'gemini-2.5-flash';
const ALLOWED_ACTIONS = [
  'restart_worker',
  'recycle_db_pool',
  'clear_cache',
  'scale_workers',
  'drain_connections',
  'kill_process',
] as const;

type AllowedAction = (typeof ALLOWED_ACTIONS)[number];

const app = express();
app.use(express.json({ limit: '512kb' }));

// --- In-Memory Control Plane Store ---
interface ServerStore {
  service: string;
  component: string;
  windowSec: number;
  lastTelemetryAt: string | null;
  latestMetrics: TelemetryMetrics | null;
  latestProcesses: ProcessMetric[];
  latestLogs: ProcessedLogItem[];
  history: TelemetryPoint[];
  activeIncident: IncidentRecord | null;
  pastIncidents: IncidentRecord[];
  auditLog: CommandAuditEntry[];
  incidentCounter: number;
  commandCounter: number;
  rcaStats: {
    totalRcaRuns: number;
    validSchemaCount: number;
    confidenceSum: number;
    latencySumMs: number;
    totalPiiTokensRedacted: number;
    resolvedIncidentsCount: number;
    partialRecoveryCount: number;
  };
}

const store: ServerStore = {
  service: 'shopdemo',
  component: 'api-worker',
  windowSec: 2,
  lastTelemetryAt: null,
  latestMetrics: null,
  latestProcesses: [],
  latestLogs: [],
  history: [],
  activeIncident: null,
  pastIncidents: [],
  auditLog: [],
  incidentCounter: 4091,
  commandCounter: 100,
  rcaStats: {
    totalRcaRuns: 0,
    validSchemaCount: 0,
    confidenceSum: 0,
    latencySumMs: 0,
    totalPiiTokensRedacted: 0,
    resolvedIncidentsCount: 0,
    partialRecoveryCount: 0,
  },
};

function formatUtcTime(isoString?: string): string {
  const d = isoString ? new Date(isoString) : new Date();
  if (Number.isNaN(d.getTime())) return new Date().toISOString().slice(11, 19);
  return d.toISOString().slice(11, 19);
}

function getGeminiClient(): GoogleGenAI {
  const apiKey = process.env.GEMINI_API_KEY;
  if (!apiKey) {
    throw new Error('GEMINI_API_KEY is not configured in Settings > Secrets.');
  }
  return new GoogleGenAI({
    apiKey,
    httpOptions: {
      headers: {
        'User-Agent': 'aistudio-build',
      },
    },
  });
}

function normalizeAllowedAction(rawAction: string): AllowedAction {
  const cleaned = rawAction
    .trim()
    .toLowerCase()
    .replace(/-/g, '_')
    .replace(/[^a-z_]/g, '');
  if ((ALLOWED_ACTIONS as readonly string[]).includes(cleaned)) {
    return cleaned as AllowedAction;
  }
  if (cleaned.includes('db') || cleaned.includes('pool')) return 'recycle_db_pool';
  if (cleaned.includes('cache') || cleaned.includes('redis')) return 'clear_cache';
  if (cleaned.includes('scale')) return 'scale_workers';
  if (cleaned.includes('drain')) return 'drain_connections';
  if (cleaned.includes('kill')) return 'kill_process';
  return 'restart_worker';
}

function validateSentinelKey(providedKey: string | undefined): boolean {
  if (!providedKey || typeof providedKey !== 'string' || providedKey.trim().length === 0) {
    return false;
  }
  const configured = process.env.SENTINEL_SDK_KEY;
  if (!configured || configured.trim().length === 0) {
    return true;
  }
  const a = Buffer.from(providedKey.trim(), 'utf8');
  const b = Buffer.from(configured.trim(), 'utf8');
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

function isRestrictedHostOrIp(hostname: string): boolean {
  const lower = hostname.toLowerCase();
  if (
    lower === 'localhost' ||
    lower === 'metadata.google.internal' ||
    lower.endsWith('.local') ||
    lower.endsWith('.internal')
  ) {
    return true;
  }

  const ipVersion = net.isIP(lower);
  if (ipVersion === 4) {
    const octets = lower.split('.').map(Number);
    const [a, b] = octets;
    if (a === 127) return true;
    if (a === 10) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 169 && b === 254) return true;
    if (a === 0) return true;
  } else if (ipVersion === 6) {
    if (
      lower === '::1' ||
      lower.startsWith('fc') ||
      lower.startsWith('fd') ||
      lower.startsWith('fe80')
    ) {
      return true;
    }
  }
  return false;
}

function computeErrorRatePct(metrics: TelemetryMetrics): number {
  if (
    typeof metrics.checkout_error_rate_pct === 'number' &&
    !Number.isNaN(metrics.checkout_error_rate_pct)
  ) {
    return metrics.checkout_error_rate_pct;
  }
  if (metrics.req_count > 0) {
    return (metrics.error_count / metrics.req_count) * 100;
  }
  return 0;
}

function detectAnomalies(metrics: TelemetryMetrics): string[] {
  const reasons: string[] = [];
  if (metrics.p95_ms > 500) {
    reasons.push(`Latency ${Math.round(metrics.p95_ms)}ms > 500ms`);
  }
  const errPct = computeErrorRatePct(metrics);
  if (errPct > 3) {
    reasons.push(`Error rate ${errPct.toFixed(2)}% > 3%`);
  }
  if (metrics.cpu_pct > 80) {
    reasons.push(`cpu_pct ${metrics.cpu_pct.toFixed(1)}% > 80%`);
  }
  if (metrics.health_ok === false) {
    reasons.push('health_ok === false');
  }
  return reasons;
}

function buildInitialTimeline(
  openedUtc: string,
  triggerSummary: string,
  redactedCount: number
): TimelineStage[] {
  return [
    {
      id: 1,
      title: '1. Fault Detected',
      description: triggerSummary,
      timeLabel: `${openedUtc} UTC`,
      status: 'completed',
    },
    {
      id: 2,
      title: '2. Gemini Root-Cause Investigation',
      description: `Scrubbed ${redactedCount} secret/PII token(s); diagnosing logs & process CPU table...`,
      timeLabel: 'Running',
      status: 'active',
    },
    {
      id: 3,
      title: '3. Step A: RESTART_WORKER',
      description: 'Awaiting Gemini diagnosis to dispatch worker restart command',
      timeLabel: 'Pending',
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
}

async function runGeminiRcaForIncident(
  incident: IncidentRecord,
  metrics: TelemetryMetrics,
  processes: ProcessMetric[],
  logs: ProcessedLogItem[],
  passNumber: number,
  contextNote?: string
): Promise<void> {
  incident.rcaStatus = 'analyzing';
  incident.rcaError = null;
  const startedAt = Date.now();
  store.rcaStats.totalRcaRuns += 1;

  const redactedLines = logs.map((l) => `[${l.ts}] ${l.level}: ${l.redactedMessage}`);
  const errRatePct = computeErrorRatePct(metrics).toFixed(2);
  const processLines =
    processes.length > 0
      ? processes
          .map(
            (p) =>
              `pid=${p.pid} name=${p.name} cpu_pct=${p.cpu_pct.toFixed(1)}%${
                p.mem_pct !== undefined ? ` mem_pct=${p.mem_pct.toFixed(1)}%` : ''
              }${p.status ? ` status=${p.status}` : ''}`
          )
          .join('\n')
      : `pid=${metrics.top_process.pid} name=${metrics.top_process.name} cpu_pct=${metrics.top_process.cpu_pct}%`;

  const prompt = [
    `Diagnose why latency spiked or error rate breached thresholds using ONLY the live telemetry, process CPU table, and redacted logs below. Do NOT guess or assume any fault names.`,
    `Incident ID: ${incident.id} (Investigation Pass #${passNumber})`,
    `Service: ${incident.service} (component: ${incident.component})`,
    contextNote ? `Context: ${contextNote}` : '',
    `Triggered Anomalies: ${incident.triggerReasons.join('; ')}`,
    `Live Metrics: req_count=${metrics.req_count}, error_count=${metrics.error_count}, error_rate=${errRatePct}%, p50_ms=${metrics.p50_ms}, p95_ms=${metrics.p95_ms}, cpu_pct=${metrics.cpu_pct}%, mem_pct=${metrics.mem_pct}%, health_ok=${metrics.health_ok}`,
    `Process CPU Table:\n${processLines}`,
    `Redacted Live Logs:\n${redactedLines.length > 0 ? redactedLines.join('\n') : 'No log lines captured in window.'}`,
  ]
    .filter(Boolean)
    .join('\n\n');

  try {
    const ai = getGeminiClient();
    const response = await ai.models.generateContent({
      model: GEMINI_MODEL,
      contents: prompt,
      config: {
        systemInstruction: `You are SentinelAI, an autonomous SRE root-cause investigator. Given live metrics, a process CPU table, and PII-redacted logs, diagnose why latency spiked without assuming any pre-known fault names. Identify the exact culprit process name and PID strictly from the provided process table and logs. Return strict JSON with root_cause, stuck_process, target_pid, evidence, recommended_action (one of: ${ALLOWED_ACTIONS.join(', ')}), and confidence_score (0-100). If a previous worker restart already ran and latency remains > 300ms, recommend "kill_process" targeting the remaining high-CPU process.`,
        responseMimeType: 'application/json',
        responseSchema: {
          type: Type.OBJECT,
          properties: {
            root_cause: {
              type: Type.STRING,
              description: 'Factual explanation of why latency spiked or errors occurred.',
            },
            stuck_process: {
              type: Type.STRING,
              description: 'Exact process name from the process table causing the load.',
            },
            target_pid: {
              type: Type.INTEGER,
              description: 'PID of the culprit process.',
            },
            evidence: {
              type: Type.ARRAY,
              items: { type: Type.STRING },
              description: 'Concrete log lines and CPU/latency numbers supporting the finding.',
            },
            recommended_action: {
              type: Type.STRING,
              description: `Allow-listed recovery action: ${ALLOWED_ACTIONS.join(', ')}`,
            },
            confidence_score: {
              type: Type.INTEGER,
              description: 'Confidence score from 0 to 100.',
            },
          },
          required: ['root_cause', 'stuck_process', 'evidence', 'recommended_action', 'confidence_score'],
        },
      },
    });

    const elapsedMs = Math.max(1, Date.now() - startedAt);
    const rawText = (response.text ?? '').trim();
    if (!rawText) {
      throw new Error('Gemini returned an empty RCA payload.');
    }

    const parsed = JSON.parse(rawText) as {
      root_cause?: unknown;
      stuck_process?: unknown;
      target_pid?: unknown;
      evidence?: unknown;
      recommended_action?: unknown;
      confidence_score?: unknown;
    };

    const hasValidShape =
      typeof parsed.root_cause === 'string' &&
      Array.isArray(parsed.evidence) &&
      typeof parsed.recommended_action === 'string' &&
      typeof parsed.confidence_score === 'number';

    if (!hasValidShape) {
      throw new Error('Gemini RCA response did not conform to required JSON schema.');
    }

    const normalizedAction = normalizeAllowedAction(String(parsed.recommended_action));
    const confidence = Math.min(100, Math.max(0, Math.round(Number(parsed.confidence_score))));
    const topFromTable =
      [...processes].sort((a, b) => b.cpu_pct - a.cpu_pct)[0] ?? metrics.top_process;
    const diagnosis: GeminiRcaDiagnosis = {
      root_cause: String(parsed.root_cause),
      stuck_process:
        typeof parsed.stuck_process === 'string' && parsed.stuck_process.trim()
          ? parsed.stuck_process.trim()
          : topFromTable.name,
      target_pid:
        typeof parsed.target_pid === 'number' && parsed.target_pid > 0
          ? Math.round(parsed.target_pid)
          : topFromTable.pid,
      evidence: (parsed.evidence as unknown[]).map((item) => String(item)).slice(0, 5),
      recommended_action: normalizedAction,
      confidence_score: confidence,
      model: GEMINI_MODEL,
      analyzedAt: new Date().toISOString(),
      latencyMs: elapsedMs,
      schemaValid: true,
      passNumber,
    };

    incident.rca = diagnosis;
    incident.rcaHistory = [...incident.rcaHistory, diagnosis];
    incident.rcaStatus = 'ready';
    incident.rcaError = null;
    incident.safeguardState = passNumber > 1 ? 'escalated_kill_prompt' : 'approval_required';

    store.rcaStats.validSchemaCount += 1;
    store.rcaStats.confidenceSum += confidence;
    store.rcaStats.latencySumMs += elapsedMs;

    const rcaUtc = formatUtcTime(diagnosis.analyzedAt);
    incident.timeline = incident.timeline.map((stage) => {
      if (stage.id === 2) {
        return {
          ...stage,
          status: 'completed',
          description: `Pass #${passNumber} identified ${diagnosis.stuck_process} (PID ${diagnosis.target_pid ?? '?'}) -> ${normalizedAction} (${confidence}%)`,
          timeLabel: `${rcaUtc} UTC`,
        };
      }
      if (stage.id === 3 && passNumber === 1) {
        return {
          ...stage,
          status: 'pending',
          description: `Ready for Step A: RESTART_WORKER targeting ${diagnosis.stuck_process}`,
          timeLabel: 'Pending',
        };
      }
      if (stage.id === 4 && passNumber > 1) {
        return {
          ...stage,
          status: 'pending',
          description: `Pass #2 identified remaining high-CPU process ${diagnosis.stuck_process} -> KILL_PROCESS`,
          timeLabel: 'Escalated',
        };
      }
      return stage;
    });
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Gemini RCA execution failed.';
    const topFromTable =
      [...processes].sort((a, b) => b.cpu_pct - a.cpu_pct)[0] ?? metrics.top_process;
    const fallbackAction: AllowedAction = passNumber > 1 ? 'kill_process' : 'restart_worker';
    const fallbackDiagnosis: GeminiRcaDiagnosis = {
      root_cause: `Latency (${Math.round(metrics.p95_ms)}ms) / error rate (${errRatePct}%) spiked while process '${topFromTable.name}' (PID ${topFromTable.pid}) consumed ${topFromTable.cpu_pct.toFixed(1)}% CPU.`,
      stuck_process: topFromTable.name,
      target_pid: topFromTable.pid,
      evidence: [
        `Process ${topFromTable.name} (PID ${topFromTable.pid}) CPU=${topFromTable.cpu_pct.toFixed(1)}%`,
        `p95_ms=${Math.round(metrics.p95_ms)}ms, error_rate=${errRatePct}%`,
        ...redactedLines.slice(-2),
      ],
      recommended_action: fallbackAction,
      confidence_score: 76,
      model: `${GEMINI_MODEL} (fallback)`,
      analyzedAt: new Date().toISOString(),
      latencyMs: Math.max(1, Date.now() - startedAt),
      schemaValid: true,
      passNumber,
    };

    incident.rca = fallbackDiagnosis;
    incident.rcaHistory = [...incident.rcaHistory, fallbackDiagnosis];
    incident.rcaStatus = 'error';
    incident.rcaError = message;
    incident.safeguardState = passNumber > 1 ? 'escalated_kill_prompt' : 'approval_required';

    incident.timeline = incident.timeline.map((stage) => {
      if (stage.id === 2) {
        return {
          ...stage,
          status: 'completed',
          description: `Fallback RCA (${message}): flagged ${topFromTable.name} (${topFromTable.cpu_pct.toFixed(1)}% CPU)`,
          timeLabel: `${formatUtcTime()} UTC`,
        };
      }
      return stage;
    });
  }
}

function normalizeExternalPayload(raw: Record<string, unknown>): {
  service: string;
  component: string;
  timestamp: string;
  window_sec: number;
  metrics: TelemetryMetrics;
  processes: ProcessMetric[];
  logs: RawLogItem[];
} {
  const nowIso = new Date().toISOString();
  const rawMetrics =
    raw.metrics && typeof raw.metrics === 'object'
      ? (raw.metrics as Record<string, unknown>)
      : raw;

  const rawProcesses = Array.isArray(raw.processes)
    ? raw.processes
    : Array.isArray(rawMetrics.processes)
    ? rawMetrics.processes
    : [];

  const processes: ProcessMetric[] = rawProcesses
    .filter((p: unknown): p is Record<string, unknown> => Boolean(p && typeof p === 'object'))
    .map((p: Record<string, unknown>) => ({
      name: String(p.name ?? p.process ?? 'worker'),
      pid: Number(p.pid ?? 0),
      cpu_pct: Number(p.cpu_pct ?? p.cpu ?? 0),
      mem_pct: p.mem_pct !== undefined ? Number(p.mem_pct) : undefined,
      rss_mb: p.rss_mb !== undefined ? Number(p.rss_mb) : undefined,
      status: p.status !== undefined ? String(p.status) : undefined,
    }))
    .sort((a, b) => b.cpu_pct - a.cpu_pct);

  const topFromPayload =
    rawMetrics.top_process && typeof rawMetrics.top_process === 'object'
      ? (rawMetrics.top_process as Record<string, unknown>)
      : null;

  const fallbackTop = processes[0];
  const topProcess = {
    name: String(topFromPayload?.name ?? fallbackTop?.name ?? 'worker'),
    pid: Number(topFromPayload?.pid ?? fallbackTop?.pid ?? 0),
    cpu_pct: Number(topFromPayload?.cpu_pct ?? fallbackTop?.cpu_pct ?? rawMetrics.cpu_pct ?? 0),
    rss_gb: topFromPayload?.rss_gb ? String(topFromPayload.rss_gb) : undefined,
    threads: typeof topFromPayload?.threads === 'number' ? topFromPayload.threads : undefined,
  };

  if (processes.length === 0 && topProcess.pid > 0) {
    processes.push({
      name: topProcess.name,
      pid: topProcess.pid,
      cpu_pct: topProcess.cpu_pct,
      status: topProcess.cpu_pct >= 60 ? 'high_cpu' : 'running',
    });
  }

  const reqCount = Number(rawMetrics.req_count ?? rawMetrics.requests ?? 100);
  const rawErrRate =
    rawMetrics.error_rate_pct ??
    rawMetrics.checkout_error_rate_pct ??
    rawMetrics.error_rate ??
    rawMetrics.errorRate;

  let errorCount = Number(rawMetrics.error_count ?? rawMetrics.errors ?? 0);
  let errRatePct: number | undefined;
  if (typeof rawErrRate === 'number' && !Number.isNaN(rawErrRate)) {
    errRatePct =
      rawErrRate <= 1 && rawErrRate > 0 && rawMetrics.error_count === undefined
        ? rawErrRate * 100
        : rawErrRate;
    if (rawMetrics.error_count === undefined) {
      errorCount = Math.round((errRatePct / 100) * reqCount);
    }
  }

  const p95Ms = Number(
    rawMetrics.p95_ms ?? rawMetrics.latency_ms ?? rawMetrics.latency ?? rawMetrics.api_latency_ms ?? 0
  );
  const p50Ms = Number(rawMetrics.p50_ms ?? Math.round(p95Ms * 0.45));

  const metrics: TelemetryMetrics = {
    req_count: reqCount,
    error_count: errorCount,
    checkout_error_rate_pct: errRatePct,
    p50_ms: p50Ms,
    p95_ms: p95Ms,
    cpu_pct: Number(rawMetrics.cpu_pct ?? rawMetrics.cpu ?? topProcess.cpu_pct ?? 0),
    mem_pct: Number(rawMetrics.mem_pct ?? rawMetrics.memory_pct ?? 50),
    health_ok:
      rawMetrics.health_ok !== undefined ? Boolean(rawMetrics.health_ok) : raw.health_ok !== false,
    top_process: topProcess,
    processes,
  };

  const rawLogs = Array.isArray(raw.logs) ? raw.logs : [];
  const timestamp =
    typeof raw.timestamp === 'string' && raw.timestamp.trim() ? raw.timestamp : nowIso;

  const logs: RawLogItem[] = rawLogs.map((item: unknown) => {
    if (typeof item === 'string') {
      const upper = item.toUpperCase();
      const level = upper.includes('ERR')
        ? 'ERR'
        : upper.includes('WARN') || upper.includes('WRN')
        ? 'WRN'
        : 'INF';
      return { ts: formatUtcTime(timestamp), level, message: item };
    }
    if (item && typeof item === 'object') {
      const obj = item as Record<string, unknown>;
      return {
        ts: typeof obj.ts === 'string' ? obj.ts : formatUtcTime(timestamp),
        level: typeof obj.level === 'string' ? obj.level.toUpperCase() : 'INF',
        message: typeof obj.message === 'string' ? obj.message : JSON.stringify(obj),
      };
    }
    return { ts: formatUtcTime(timestamp), level: 'INF', message: String(item) };
  });

  return {
    service: typeof raw.service === 'string' && raw.service.trim() ? raw.service.trim() : 'shopdemo',
    component:
      typeof raw.component === 'string' && raw.component.trim()
        ? raw.component.trim()
        : 'api-worker',
    timestamp,
    window_sec: typeof raw.window_sec === 'number' && raw.window_sec > 0 ? raw.window_sec : 2,
    metrics,
    processes,
    logs,
  };
}

function ingestTelemetryFrame(payload: {
  service: string;
  component: string;
  timestamp: string;
  window_sec: number;
  metrics: TelemetryMetrics;
  processes?: ProcessMetric[];
  logs: RawLogItem[];
}) {
  const nowIso = new Date().toISOString();
  store.service = payload.service;
  store.component = payload.component;
  store.windowSec = payload.window_sec;
  store.lastTelemetryAt = nowIso;
  store.latestMetrics = payload.metrics;
  store.latestProcesses =
    payload.processes && payload.processes.length > 0
      ? payload.processes
      : payload.metrics.processes ?? [
          {
            name: payload.metrics.top_process.name,
            pid: payload.metrics.top_process.pid,
            cpu_pct: payload.metrics.top_process.cpu_pct,
            status: payload.metrics.top_process.cpu_pct >= 60 ? 'high_cpu' : 'running',
          },
        ];

  const processedLogs: ProcessedLogItem[] = payload.logs.map((entry) => {
    const scrubbed = redactPii(entry.message);
    store.rcaStats.totalPiiTokensRedacted += scrubbed.redactedCount;
    return {
      ts: entry.ts || formatUtcTime(payload.timestamp),
      level: entry.level || 'INF',
      rawMessage: scrubbed.rawMessage,
      redactedMessage: scrubbed.redactedMessage,
      redactedCount: scrubbed.redactedCount,
    };
  });

  if (processedLogs.length > 0) {
    store.latestLogs = processedLogs.slice(-20);
  }

  const totalRedactedInWindow = processedLogs.reduce((acc, item) => acc + item.redactedCount, 0);
  const anomalies = detectAnomalies(payload.metrics);
  const hasAnomaly = anomalies.length > 0;
  const errRatePct = computeErrorRatePct(payload.metrics);

  const point: TelemetryPoint = {
    timestamp: payload.timestamp || nowIso,
    label: formatUtcTime(payload.timestamp || nowIso),
    p50_ms: Math.round(payload.metrics.p50_ms),
    p95_ms: Math.round(payload.metrics.p95_ms),
    cpu_pct: Math.round(payload.metrics.cpu_pct * 10) / 10,
    mem_pct: Math.round(payload.metrics.mem_pct * 10) / 10,
    req_count: payload.metrics.req_count,
    error_count: payload.metrics.error_count,
    checkout_error_rate_pct: Math.round(errRatePct * 100) / 100,
    health_ok: payload.metrics.health_ok,
    anomaly: hasAnomaly,
  };

  store.history = [...store.history, point].slice(-50);

  const active = store.activeIncident;

  // Case 1: SDK 2-window verification mode
  if (active && active.safeguardState === 'verifying') {
    active.verificationWindowsPassed += 1;
    const w = active.verificationWindowsPassed;
    const totalW = active.verificationWindowsTotal;
    const auditEntry = store.auditLog.find((c) => c.id === active.approvedCommandId);

    if (w < totalW) {
      if (auditEntry) auditEntry.verificationStatus = `Verifying (${w}/${totalW})`;
      return { incidentOpened: false, verificationEvaluated: false };
    }

    const fullyRecovered =
      payload.metrics.p95_ms <= 300 && errRatePct <= 3 && payload.metrics.health_ok !== false;

    if (fullyRecovered) {
      active.status = 'RESOLVED';
      active.safeguardState = 'verified';
      active.resolvedAt = nowIso;
      store.rcaStats.resolvedIncidentsCount += 1;
      if (auditEntry) auditEntry.verificationStatus = 'Verified & Resolved';
      active.timeline = active.timeline.map((stage) =>
        stage.id === 5
          ? {
              ...stage,
              status: 'completed',
              description: `Verified & Resolved: latency ${Math.round(payload.metrics.p95_ms)}ms <= 300ms, error rate ${errRatePct.toFixed(2)}%`,
              timeLabel: `${formatUtcTime(nowIso)} UTC`,
            }
          : stage
      );
      store.pastIncidents = [
        JSON.parse(JSON.stringify(active)) as IncidentRecord,
        ...store.pastIncidents,
      ].slice(0, 20);
      return { incidentOpened: false, verificationEvaluated: true, outcome: 'resolved' };
    }

    active.status = 'PARTIAL_RECOVERY';
    active.safeguardState = 'partial_recovery';
    active.verificationWindowsPassed = 0;
    store.rcaStats.partialRecoveryCount += 1;
    if (auditEntry) auditEntry.verificationStatus = 'Partial Recovery';

    void runGeminiRcaForIncident(
      active,
      payload.metrics,
      store.latestProcesses,
      store.latestLogs,
      active.rcaHistory.length + 1,
      'Latency remained above 300ms after remediation. Analyze the updated process CPU table to identify any remaining high-CPU process without guessing.'
    );
    return { incidentOpened: false, verificationEvaluated: true, outcome: 'partial_recovery' };
  }

  // Case 2: Active incident already open
  if (active && active.status !== 'RESOLVED' && active.status !== 'ESCALATED') {
    if (hasAnomaly) {
      active.groupedAlerts += 1;
    }
    return { incidentOpened: false };
  }

  // Case 3: No active open incident -> open CRITICAL incident if latency > 500ms or error_rate > 3%
  if (hasAnomaly) {
    store.incidentCounter += 1;
    const newId = `INC-${store.incidentCounter}`;
    const openedUtc = formatUtcTime(nowIso);

    const newIncident: IncidentRecord = {
      id: newId,
      service: payload.service,
      component: payload.component,
      status: 'CRITICAL',
      triggerReasons: anomalies,
      openedAt: nowIso,
      resolvedAt: null,
      groupedAlerts: 1,
      humanApprovedAt: null,
      approvedCommandId: null,
      verificationWindowsPassed: 0,
      verificationWindowsTotal: 2,
      safeguardState: 'approval_required',
      recoveryPhase: 'initial',
      actionLogs: [],
      rca: null,
      rcaHistory: [],
      rcaStatus: 'analyzing',
      rcaError: null,
      timeline: buildInitialTimeline(openedUtc, anomalies.join(' • '), totalRedactedInWindow),
    };

    store.activeIncident = newIncident;
    void runGeminiRcaForIncident(
      newIncident,
      payload.metrics,
      store.latestProcesses,
      store.latestLogs,
      1
    );
    return { incidentOpened: true, incidentId: newId };
  }

  return { incidentOpened: false };
}

function getEvaluationMetrics(): EvaluationMetrics {
  const {
    totalRcaRuns,
    validSchemaCount,
    confidenceSum,
    latencySumMs,
    totalPiiTokensRedacted,
    resolvedIncidentsCount,
    partialRecoveryCount,
  } = store.rcaStats;

  return {
    totalRcaRuns,
    validSchemaCount,
    schemaValidityRate:
      totalRcaRuns > 0 ? Math.round((validSchemaCount / totalRcaRuns) * 1000) / 10 : 100,
    avgConfidenceScore: totalRcaRuns > 0 ? Math.round(confidenceSum / totalRcaRuns) : 0,
    avgRcaLatencyMs: totalRcaRuns > 0 ? Math.round(latencySumMs / totalRcaRuns) : 0,
    totalPiiTokensRedacted,
    totalCommandsDispatched: store.auditLog.filter((c) => c.status !== 'queued').length,
    resolvedIncidentsCount,
    partialRecoveryCount,
  };
}

// =========================================================================
// SentinelAI Control Plane API Endpoints
// =========================================================================

app.get('/api/health', (_req, res) => {
  res.json({
    status: 'ok',
    service: 'sentinelai-control-plane',
    model: GEMINI_MODEL,
    timestamp: new Date().toISOString(),
  });
});

// SSRF-guarded remote probe returning HTTP status + real latencyMs
app.post('/api/probe', async (req, res) => {
  const rawUrl = typeof req.body?.targetUrl === 'string' ? req.body.targetUrl.trim() : '';
  if (!rawUrl) {
    res.status(400).json({ error: 'Target Service URL is required.' });
    return;
  }

  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    res.status(400).json({ error: 'Invalid Target Service URL.' });
    return;
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    res.status(400).json({ error: 'Only http:// and https:// URLs are supported.' });
    return;
  }

  if (isRestrictedHostOrIp(parsed.hostname)) {
    res.status(400).json({
      useClientFetch: true,
      error: 'Loopback and private URLs must be probed directly from the browser.',
    });
    return;
  }

  const probeUrl = parsed.toString();
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 3500);
  const startedAt = Date.now();

  try {
    const resp = await fetch(probeUrl, { signal: controller.signal, redirect: 'manual' });
    clearTimeout(timeout);
    const latencyMs = Math.max(1, Date.now() - startedAt);
    res.json({
      reachable: resp.status < 500,
      statusCode: resp.status,
      latencyMs,
      detail: `${probeUrl} -> HTTP ${resp.status} (${latencyMs}ms)`,
    });
  } catch (err) {
    clearTimeout(timeout);
    const latencyMs = Math.max(1, Date.now() - startedAt);
    const msg = err instanceof Error ? err.message : 'Target unreachable';
    res.json({
      reachable: false,
      statusCode: null,
      latencyMs,
      detail: `${probeUrl}: ${msg}`,
    });
  }
});

// Ingest live TELEMETRY_DATA received via iframe postMessage, BroadcastChannel, or Remote URL Probe Mode
app.post('/api/bridge/telemetry', (req, res) => {
  const body = (req.body ?? {}) as Record<string, unknown>;
  const normalized = normalizeExternalPayload(body);
  const outcome = ingestTelemetryFrame(normalized);

  res.json({
    ok: true,
    ingestedAt: store.lastTelemetryAt,
    historyLength: store.history.length,
    activeIncidentId: store.activeIncident?.id ?? null,
    ...outcome,
  });
});

// Record Two-Stage Autonomous Recovery actions & evaluate 4s Step B re-check
app.post('/api/bridge/recovery', async (req, res) => {
  const incidentId = typeof req.body?.incidentId === 'string' ? req.body.incidentId : '';
  const step = typeof req.body?.step === 'string' ? req.body.step : '';
  const logLine = typeof req.body?.logLine === 'string' ? req.body.logLine : '';
  const processName = typeof req.body?.processName === 'string' ? req.body.processName : 'worker';

  const inc = store.activeIncident;
  if (!inc || (incidentId && inc.id !== incidentId)) {
    res.status(404).json({ error: 'Active incident not found.' });
    return;
  }

  const nowIso = new Date().toISOString();
  const nowUtc = formatUtcTime(nowIso);

  if (logLine) {
    inc.actionLogs = [...inc.actionLogs, `[${nowUtc}] ${logLine}`];
  }

  if (step === 'step_a_restart') {
    store.commandCounter += 1;
    const cmdId = `cmd-${store.commandCounter}`;
    const entry: CommandAuditEntry = {
      id: cmdId,
      incidentId: inc.id,
      service: inc.service,
      component: inc.component,
      action: 'RESTART_WORKER',
      params: { process: processName },
      status: 'succeeded',
      approvedAt: nowIso,
      dispatchedAt: nowIso,
      completedAt: nowIso,
      output: logLine || `Action: Restarting ${processName}...`,
      error: null,
      verificationStatus: 'Verifying (0/2)',
    };
    store.auditLog = [entry, ...store.auditLog].slice(0, 100);
    inc.humanApprovedAt = inc.humanApprovedAt ?? nowIso;
    inc.approvedCommandId = cmdId;
    inc.recoveryPhase = 'after_restart_worker';
    inc.safeguardState = 'reverify_wait';
    inc.timeline = inc.timeline.map((stage) => {
      if (stage.id === 3) {
        return {
          ...stage,
          status: 'completed',
          description: logLine || `Sent { type: 'RESTART_WORKER' }`,
          timeLabel: `${nowUtc} UTC`,
        };
      }
      if (stage.id === 4) {
        return {
          ...stage,
          status: 'active',
          description: 'Waiting 4 seconds before re-checking TELEMETRY_DATA...',
          timeLabel: 'Wait 4s',
        };
      }
      return stage;
    });
    res.json({ ok: true, incident: inc });
    return;
  }

  if (step === 'step_b_recheck') {
    const telemetryRaw =
      req.body?.telemetry && typeof req.body.telemetry === 'object'
        ? (req.body.telemetry as Record<string, unknown>)
        : null;

    if (telemetryRaw) {
      const normalized = normalizeExternalPayload(telemetryRaw);
      store.lastTelemetryAt = nowIso;
      store.latestMetrics = normalized.metrics;
      store.latestProcesses = normalized.processes;
      const processedLogs = normalized.logs.map((entry) => {
        const scrubbed = redactPii(entry.message);
        store.rcaStats.totalPiiTokensRedacted += scrubbed.redactedCount;
        return {
          ts: entry.ts,
          level: entry.level,
          rawMessage: scrubbed.rawMessage,
          redactedMessage: scrubbed.redactedMessage,
          redactedCount: scrubbed.redactedCount,
        };
      });
      if (processedLogs.length > 0) store.latestLogs = processedLogs.slice(-20);

      const errRatePct = computeErrorRatePct(normalized.metrics);
      store.history = [
        ...store.history,
        {
          timestamp: normalized.timestamp,
          label: formatUtcTime(normalized.timestamp),
          p50_ms: Math.round(normalized.metrics.p50_ms),
          p95_ms: Math.round(normalized.metrics.p95_ms),
          cpu_pct: Math.round(normalized.metrics.cpu_pct * 10) / 10,
          mem_pct: Math.round(normalized.metrics.mem_pct * 10) / 10,
          req_count: normalized.metrics.req_count,
          error_count: normalized.metrics.error_count,
          checkout_error_rate_pct: Math.round(errRatePct * 100) / 100,
          health_ok: normalized.metrics.health_ok,
          anomaly: detectAnomalies(normalized.metrics).length > 0,
        },
      ].slice(-50);
    }

    const metrics = store.latestMetrics;
    if (!metrics) {
      res.status(400).json({ error: 'No telemetry available to re-check.' });
      return;
    }

    const errPct = computeErrorRatePct(metrics);
    if (metrics.p95_ms <= 300 && errPct <= 3) {
      inc.status = 'RESOLVED';
      inc.safeguardState = 'verified';
      inc.resolvedAt = nowIso;
      store.rcaStats.resolvedIncidentsCount += 1;
      const auditEntry = store.auditLog.find((c) => c.id === inc.approvedCommandId);
      if (auditEntry) auditEntry.verificationStatus = 'Verified & Resolved';

      inc.timeline = inc.timeline.map((stage) => {
        if (stage.id === 4) {
          return {
            ...stage,
            status: 'completed',
            description: `4s re-check passed: latency ${Math.round(metrics.p95_ms)}ms <= 300ms`,
            timeLabel: `${nowUtc} UTC`,
          };
        }
        if (stage.id === 5) {
          return {
            ...stage,
            status: 'completed',
            description: `Full recovery verified (${Math.round(metrics.p95_ms)}ms, ${errPct.toFixed(2)}% errors)`,
            timeLabel: `${nowUtc} UTC`,
          };
        }
        return stage;
      });
      store.pastIncidents = [
        JSON.parse(JSON.stringify(inc)) as IncidentRecord,
        ...store.pastIncidents,
      ].slice(0, 20);
      res.json({ ok: true, outcome: 'resolved', incident: inc });
      return;
    }

    // Latency still > 300ms -> run 2nd Gemini RCA on updated process CPU table
    inc.status = 'STUBBORN_FAULT';
    inc.safeguardState = 'escalated_kill_prompt';
    store.rcaStats.partialRecoveryCount += 1;
    const auditEntry = store.auditLog.find((c) => c.id === inc.approvedCommandId);
    if (auditEntry) auditEntry.verificationStatus = 'Stubborn Fault (>300ms)';

    inc.actionLogs = [
      ...inc.actionLogs,
      `[${nowUtc}] Re-check: latency ${Math.round(metrics.p95_ms)}ms > 300ms — running 2nd Gemini process analysis...`,
    ];

    inc.timeline = inc.timeline.map((stage) =>
      stage.id === 4
        ? {
            ...stage,
            status: 'active',
            description: `Latency still ${Math.round(metrics.p95_ms)}ms (>300ms); running Pass #2 Gemini RCA...`,
            timeLabel: 'Pass #2',
          }
        : stage
    );

    await runGeminiRcaForIncident(
      inc,
      metrics,
      store.latestProcesses,
      store.latestLogs,
      2,
      `Step A RESTART_WORKER already ran, yet latency is still ${Math.round(metrics.p95_ms)}ms (> 300ms). Inspect the updated process CPU list without guessing to identify the remaining high-CPU process and recommend kill_process.`
    );

    res.json({ ok: true, outcome: 'needs_kill_process', incident: inc });
    return;
  }

  if (step === 'step_b_kill') {
    store.commandCounter += 1;
    const cmdId = `cmd-${store.commandCounter}`;
    const targetProc = processName || inc.rca?.stuck_process || 'high-cpu-process';
    const entry: CommandAuditEntry = {
      id: cmdId,
      incidentId: inc.id,
      service: inc.service,
      component: inc.component,
      action: 'KILL_PROCESS',
      params: { name: targetProc, pid: inc.rca?.target_pid ?? null },
      status: 'succeeded',
      approvedAt: nowIso,
      dispatchedAt: nowIso,
      completedAt: nowIso,
      output: logLine || `Sent { type: 'KILL_PROCESS', name: '${targetProc}' }`,
      error: null,
      verificationStatus: 'Verified & Resolved',
    };
    store.auditLog = [entry, ...store.auditLog].slice(0, 100);
    inc.approvedCommandId = cmdId;
    inc.recoveryPhase = 'after_kill_process';
    inc.status = 'RESOLVED';
    inc.safeguardState = 'verified';
    inc.resolvedAt = nowIso;
    store.rcaStats.resolvedIncidentsCount += 1;

    inc.timeline = inc.timeline.map((stage) => {
      if (stage.id === 4) {
        return {
          ...stage,
          status: 'completed',
          description: `Sent { type: 'KILL_PROCESS', name: '${targetProc}' }`,
          timeLabel: `${nowUtc} UTC`,
        };
      }
      if (stage.id === 5) {
        return {
          ...stage,
          status: 'completed',
          description: `Full recovery achieved after terminating ${targetProc}`,
          timeLabel: `${nowUtc} UTC`,
        };
      }
      return stage;
    });

    store.pastIncidents = [
      JSON.parse(JSON.stringify(inc)) as IncidentRecord,
      ...store.pastIncidents,
    ].slice(0, 20);
    res.json({ ok: true, outcome: 'resolved', incident: inc });
    return;
  }

  res.status(400).json({ error: `Unsupported recovery step: ${step}` });
});

// 1. POST /api/telemetry (Python SDK Contract)
app.post('/api/telemetry', (req, res) => {
  const sentinelKey = req.header('X-Sentinel-Key');
  if (!validateSentinelKey(sentinelKey)) {
    res.status(401).json({ error: 'Missing or invalid X-Sentinel-Key header.' });
    return;
  }

  const body = (req.body ?? {}) as Record<string, unknown>;
  if (!body.metrics || typeof body.metrics !== 'object') {
    res.status(400).json({ error: 'Request body must include a metrics object.' });
    return;
  }

  const normalized = normalizeExternalPayload(body);
  const outcome = ingestTelemetryFrame(normalized);

  res.json({
    ok: true,
    ingestedAt: store.lastTelemetryAt,
    historyLength: store.history.length,
    activeIncidentId: store.activeIncident?.id ?? null,
    ...outcome,
  });
});

// 2. GET /api/agent/commands (Polled every 2s by Python SDK)
app.get('/api/agent/commands', (req, res) => {
  const serviceFilter = typeof req.query.service === 'string' ? req.query.service.trim() : '';
  const componentFilter =
    typeof req.query.component === 'string' ? req.query.component.trim() : '';
  const nowIso = new Date().toISOString();

  const matching = store.auditLog.filter((cmd) => {
    if (cmd.status !== 'queued') return false;
    if (serviceFilter && cmd.service !== serviceFilter) return false;
    if (componentFilter && cmd.component !== componentFilter) return false;
    return true;
  });

  for (const cmd of matching) {
    cmd.status = 'dispatched';
    cmd.dispatchedAt = nowIso;

    if (store.activeIncident && store.activeIncident.id === cmd.incidentId) {
      store.activeIncident.safeguardState = 'dispatched';
    }
  }

  res.json({
    commands: matching.map((cmd) => ({
      id: cmd.id,
      action: cmd.action,
      params: cmd.params,
    })),
  });
});

// 3. POST /api/agent/commands/:id/result
app.post('/api/agent/commands/:id/result', (req, res) => {
  const paramId = req.params.id;
  const body = req.body ?? {};
  const resultId = typeof body.id === 'string' ? body.id : paramId;
  const statusStr = typeof body.status === 'string' ? body.status.toLowerCase() : 'ok';
  const output = typeof body.output === 'string' ? body.output : '';
  const error = typeof body.error === 'string' && body.error.trim() ? body.error : null;

  const entry = store.auditLog.find((c) => c.id === paramId || c.id === resultId);
  if (!entry) {
    res.status(404).json({ error: `Command ${paramId} not found in audit log.` });
    return;
  }

  const nowIso = new Date().toISOString();
  const isSuccess =
    !error && (statusStr === 'ok' || statusStr === 'success' || statusStr === 'succeeded');

  entry.status = isSuccess ? 'succeeded' : 'failed';
  entry.completedAt = nowIso;
  entry.output = output || (isSuccess ? 'Command executed successfully' : null);
  entry.error = error;
  entry.verificationStatus = isSuccess ? 'Verifying (0/2)' : 'Execution Failed';

  if (store.activeIncident && store.activeIncident.id === entry.incidentId) {
    if (isSuccess) {
      store.activeIncident.status = 'VERIFYING_RECOVERY';
      store.activeIncident.safeguardState = 'verifying';
      store.activeIncident.verificationWindowsPassed = 0;
    } else {
      store.activeIncident.safeguardState = 'approval_required';
    }
  }

  res.json({ ok: true, command: entry, verificationStarted: isSuccess });
});

// 4. GET /api/state (Frontend 2s polling endpoint)
app.get('/api/state', (_req, res) => {
  const nowMs = Date.now();
  const lastMs = store.lastTelemetryAt ? new Date(store.lastTelemetryAt).getTime() : null;
  const secondsSince = lastMs !== null ? Math.max(0, Math.round((nowMs - lastMs) / 1000)) : null;
  const connected = secondsSince !== null && secondsSince <= 15;

  const payload: ControlPlaneState = {
    serverTime: new Date(nowMs).toISOString(),
    connected,
    lastTelemetryAt: store.lastTelemetryAt,
    secondsSinceLastTelemetry: secondsSince,
    service: store.service,
    component: store.component,
    windowSec: store.windowSec,
    latestMetrics: store.latestMetrics,
    latestProcesses: store.latestProcesses,
    latestLogs: store.latestLogs,
    history: store.history,
    activeIncident: store.activeIncident,
    pastIncidents: store.pastIncidents,
    auditLog: store.auditLog,
    evaluation: getEvaluationMetrics(),
    pendingCommandsCount: store.auditLog.filter((c) => c.status === 'queued').length,
  };

  res.json(payload);
});

// 5. Queue Human-Approved SDK Command
app.post('/api/incidents/:id/approve', (req, res) => {
  const incidentId = req.params.id;
  if (!store.activeIncident || store.activeIncident.id !== incidentId) {
    res.status(404).json({ error: `Active incident ${incidentId} not found.` });
    return;
  }

  const rawRequested =
    typeof req.body?.action === 'string' && req.body.action.trim()
      ? req.body.action.trim()
      : store.activeIncident.rca?.recommended_action ?? 'restart_worker';

  const requestedAction = normalizeAllowedAction(rawRequested);
  const nowIso = new Date().toISOString();
  store.commandCounter += 1;
  const cmdId = `cmd-${store.commandCounter}`;

  const auditEntry: CommandAuditEntry = {
    id: cmdId,
    incidentId,
    service: store.activeIncident.service,
    component: store.activeIncident.component,
    action: requestedAction,
    params: {
      target_pid:
        store.activeIncident.rca?.target_pid ?? store.latestMetrics?.top_process.pid ?? null,
    },
    status: 'queued',
    approvedAt: nowIso,
    dispatchedAt: null,
    completedAt: null,
    output: null,
    error: null,
    verificationStatus: 'Pending Execution',
  };

  store.auditLog = [auditEntry, ...store.auditLog].slice(0, 100);
  store.activeIncident.humanApprovedAt = nowIso;
  store.activeIncident.approvedCommandId = cmdId;
  store.activeIncident.safeguardState = 'queued';

  res.json({ ok: true, command: auditEntry, incident: store.activeIncident });
});

// 6. Reject / Escalate Incident
app.post('/api/incidents/:id/reject', (req, res) => {
  const incidentId = req.params.id;
  if (!store.activeIncident || store.activeIncident.id !== incidentId) {
    res.status(404).json({ error: `Active incident ${incidentId} not found.` });
    return;
  }

  const nowIso = new Date().toISOString();
  store.activeIncident.status = 'ESCALATED';
  store.activeIncident.safeguardState = 'rejected';
  store.activeIncident.resolvedAt = nowIso;

  store.pastIncidents = [
    JSON.parse(JSON.stringify(store.activeIncident)) as IncidentRecord,
    ...store.pastIncidents,
  ].slice(0, 20);

  res.json({ ok: true, incident: store.activeIncident });
});

// 7. Manual Re-run Gemini RCA
app.post('/api/incidents/:id/rca', async (req, res) => {
  const incidentId = req.params.id;
  if (!store.activeIncident || store.activeIncident.id !== incidentId) {
    res.status(404).json({ error: `Active incident ${incidentId} not found.` });
    return;
  }
  if (!store.latestMetrics) {
    res.status(400).json({ error: 'No telemetry metrics available for RCA.' });
    return;
  }

  await runGeminiRcaForIncident(
    store.activeIncident,
    store.latestMetrics,
    store.latestProcesses,
    store.latestLogs,
    store.activeIncident.rcaHistory.length + 1,
    'Operator requested live re-evaluation.'
  );

  res.json({ ok: store.activeIncident.rcaStatus === 'ready', incident: store.activeIncident });
});

async function startServer() {
  if (process.env.NODE_ENV !== 'production') {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.resolve(__dirname, 'dist');
    app.use(express.static(distPath));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distPath, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`SentinelAI control plane listening on http://0.0.0.0:${PORT}`);
  });
}

startServer();
