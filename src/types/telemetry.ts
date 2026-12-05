export type IncidentStatus =
  | 'NOMINAL'
  | 'CRITICAL'
  | 'STUBBORN_FAULT'
  | 'PARTIAL_RECOVERY'
  | 'VERIFYING_RECOVERY'
  | 'RESOLVED'
  | 'ESCALATED';

export type SafeguardState =
  | 'idle'
  | 'approval_required'
  | 'queued'
  | 'dispatched'
  | 'restarting_worker'
  | 'reverify_wait'
  | 'escalated_kill_prompt'
  | 'killing_process'
  | 'verifying'
  | 'verified'
  | 'partial_recovery'
  | 'rejected';

export type ConnectionMode =
  | 'disconnected'
  | 'connecting'
  | 'bridge_live'
  | 'remote_probe';

export type StageStatus = 'completed' | 'pending' | 'active' | 'queued' | 'rejected';

export interface ProcessMetric {
  name: string;
  pid: number;
  cpu_pct: number;
  mem_pct?: number;
  rss_mb?: number;
  status?: string;
}

export interface TopProcessInfo {
  name: string;
  pid: number;
  cpu_pct: number;
  rss_gb?: string;
  threads?: number;
}

export interface TelemetryMetrics {
  req_count: number;
  error_count: number;
  checkout_error_rate_pct?: number;
  p50_ms: number;
  p95_ms: number;
  cpu_pct: number;
  mem_pct: number;
  health_ok: boolean;
  top_process: TopProcessInfo;
  processes?: ProcessMetric[];
}

export interface RawLogItem {
  ts: string;
  level: string;
  message: string;
}

export interface ProcessedLogItem {
  ts: string;
  level: string;
  rawMessage: string;
  redactedMessage: string;
  redactedCount: number;
}

export interface TelemetryPoint {
  timestamp: string;
  label: string;
  p50_ms: number;
  p95_ms: number;
  cpu_pct: number;
  mem_pct: number;
  req_count: number;
  error_count: number;
  checkout_error_rate_pct: number;
  health_ok: boolean;
  anomaly: boolean;
}

export interface GeminiRcaDiagnosis {
  root_cause: string;
  stuck_process: string;
  target_pid: number | null;
  evidence: string[];
  recommended_action: string;
  confidence_score: number;
  model: string;
  analyzedAt: string;
  latencyMs: number;
  schemaValid: boolean;
  passNumber: number;
}

export interface TimelineStage {
  id: number;
  title: string;
  description: string;
  timeLabel: string;
  status: StageStatus;
}

export interface IncidentRecord {
  id: string;
  service: string;
  component: string;
  status: IncidentStatus;
  triggerReasons: string[];
  openedAt: string;
  resolvedAt: string | null;
  groupedAlerts: number;
  humanApprovedAt: string | null;
  approvedCommandId: string | null;
  verificationWindowsPassed: number;
  verificationWindowsTotal: number;
  safeguardState: SafeguardState;
  recoveryPhase: 'initial' | 'after_restart_worker' | 'after_kill_process';
  actionLogs: string[];
  rca: GeminiRcaDiagnosis | null;
  rcaHistory: GeminiRcaDiagnosis[];
  rcaStatus: 'idle' | 'analyzing' | 'ready' | 'error';
  rcaError: string | null;
  timeline: TimelineStage[];
}

export type CommandStatus = 'queued' | 'dispatched' | 'succeeded' | 'failed';
export type CommandVerificationStatus =
  | 'Pending Execution'
  | `Verifying (${number}/${number})`
  | 'Verified & Resolved'
  | 'Stubborn Fault (>300ms)'
  | 'Partial Recovery'
  | 'Execution Failed'
  | 'Rejected';

export interface CommandAuditEntry {
  id: string;
  incidentId: string;
  service: string;
  component: string;
  action: string;
  params: Record<string, unknown>;
  status: CommandStatus;
  approvedAt: string;
  dispatchedAt: string | null;
  completedAt: string | null;
  output: string | null;
  error: string | null;
  verificationStatus: CommandVerificationStatus;
}

export interface EvaluationMetrics {
  totalRcaRuns: number;
  validSchemaCount: number;
  schemaValidityRate: number;
  avgConfidenceScore: number;
  avgRcaLatencyMs: number;
  totalPiiTokensRedacted: number;
  totalCommandsDispatched: number;
  resolvedIncidentsCount: number;
  partialRecoveryCount: number;
}

export interface ControlPlaneState {
  serverTime: string;
  connected: boolean;
  lastTelemetryAt: string | null;
  secondsSinceLastTelemetry: number | null;
  service: string;
  component: string;
  windowSec: number;
  latestMetrics: TelemetryMetrics | null;
  latestProcesses: ProcessMetric[];
  latestLogs: ProcessedLogItem[];
  history: TelemetryPoint[];
  activeIncident: IncidentRecord | null;
  pastIncidents: IncidentRecord[];
  auditLog: CommandAuditEntry[];
  evaluation: EvaluationMetrics;
  pendingCommandsCount: number;
}
