import { useState, useEffect, useCallback, useRef } from 'react';
import { Activity, FileText, Cpu, Play, AlertTriangle, RotateCw } from 'lucide-react';
import type { ConnectionMode, ControlPlaneState } from './types/telemetry';
import { TopHeader } from './components/TopHeader';
import { KpiRow } from './components/KpiRow';
import { TelemetryChart } from './components/TelemetryChart';
import { ProcessesPanel } from './components/ProcessesPanel';
import { IncidentTimeline } from './components/IncidentTimeline';
import { ActiveIncidentPanel } from './components/ActiveIncidentPanel';
import { AuditLogView } from './components/AuditLogView';
import { EvaluationArchitectureView } from './components/EvaluationArchitectureView';

type ActiveTab = 'monitor' | 'audit' | 'evaluation';
type RemoteFaultScenario = 'nominal' | 'two_stage' | 'single_stage';
type RemoteFaultPhase = 'nominal' | 'initial' | 'after_restart_worker' | 'resolved';

const STORAGE_KEY_URL = 'sentinelai_target_url';
const DEFAULT_TARGET_URL = 'http://127.0.0.1:8000';
const BRIDGE_CHANNEL_NAME = 'shopdemo_ops';
const FALLBACK_TIMEOUT_MS = 4000;
const POLL_INTERVAL_MS = 2000;

function parseSafeHttpUrl(rawUrl: string): URL | null {
  try {
    const parsed = new URL(rawUrl.trim());
    if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
      return parsed;
    }
    return null;
  } catch {
    return null;
  }
}

function isDirectBrowserHost(parsed: URL): boolean {
  if (typeof window !== 'undefined' && parsed.origin === window.location.origin) {
    return true;
  }
  const host = parsed.hostname.toLowerCase();
  return host === '127.0.0.1' || host === 'localhost' || host === '::1';
}

function extractTelemetryPayload(rawMsg: unknown): Record<string, unknown> | null {
  if (!rawMsg || typeof rawMsg !== 'object') return null;
  const obj = rawMsg as Record<string, unknown>;
  if (obj.type !== 'TELEMETRY_DATA') return null;
  if (obj.data && typeof obj.data === 'object') {
    return obj.data as Record<string, unknown>;
  }
  if (obj.payload && typeof obj.payload === 'object') {
    return obj.payload as Record<string, unknown>;
  }
  return obj;
}

function formatElapsedMttr(
  openedAtIso: string | null,
  resolvedAtIso: string | null,
  nowMs: number
): string {
  if (!openedAtIso) return '00:00';
  const start = new Date(openedAtIso).getTime();
  const end = resolvedAtIso ? new Date(resolvedAtIso).getTime() : nowMs;
  if (Number.isNaN(start) || Number.isNaN(end)) return '00:00';
  const totalSec = Math.max(0, Math.floor((end - start) / 1000));
  const mins = String(Math.floor(totalSec / 60)).padStart(2, '0');
  const secs = String(totalSec % 60).padStart(2, '0');
  return `${mins}:${secs}`;
}

export default function App() {
  const [activeTab, setActiveTab] = useState<ActiveTab>('monitor');

  const [targetUrl, setTargetUrl] = useState<string>(() => {
    try {
      return window.localStorage.getItem(STORAGE_KEY_URL) || DEFAULT_TARGET_URL;
    } catch {
      return DEFAULT_TARGET_URL;
    }
  });
  const [activeTargetUrl, setActiveTargetUrl] = useState<string | null>(null);
  const [iframeMountKey, setIframeMountKey] = useState(0);
  const [connectionMode, setConnectionMode] = useState<ConnectionMode>('disconnected');
  const [connectionDetail, setConnectionDetail] = useState<string | null>(null);

  const [state, setState] = useState<ControlPlaneState | null>(null);
  const [selectedTimelineIncidentId, setSelectedTimelineIncidentId] = useState<string | null>(null);
  const [isRedacted, setIsRedacted] = useState(true);
  const [autoRecoverEnabled, setAutoRecoverEnabled] = useState(true);
  const [reverifyCountdownSec, setReverifyCountdownSec] = useState<number | null>(null);
  const [nowMs, setNowMs] = useState(() => Date.now());
  const [isActionSubmitting, setIsActionSubmitting] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);
  const [remoteScenarioLabel, setRemoteScenarioLabel] = useState<RemoteFaultScenario>('nominal');

  const iframeRef = useRef<HTMLIFrameElement | null>(null);
  const channelRef = useRef<BroadcastChannel | null>(null);
  const activeTargetUrlRef = useRef<string | null>(null);
  const activeTargetOriginRef = useRef<string | null>(null);
  const connectionModeRef = useRef<ConnectionMode>('disconnected');
  const fallbackTimerRef = useRef<number | null>(null);
  const pollIntervalRef = useRef<number | null>(null);
  const reverifyTimerRef = useRef<number | null>(null);
  const reverifyCountdownIntervalRef = useRef<number | null>(null);

  const latestBridgeTelemetryRef = useRef<Record<string, unknown> | null>(null);
  const remoteScenarioRef = useRef<RemoteFaultScenario>('nominal');
  const remoteFaultPhaseRef = useRef<RemoteFaultPhase>('nominal');
  const stepAAttemptedRef = useRef<Set<string>>(new Set());
  const stepBAttemptedRef = useRef<Set<string>>(new Set());

  useEffect(() => {
    connectionModeRef.current = connectionMode;
  }, [connectionMode]);

  const clearBridgeTimers = useCallback(() => {
    if (fallbackTimerRef.current !== null) {
      window.clearTimeout(fallbackTimerRef.current);
      fallbackTimerRef.current = null;
    }
    if (pollIntervalRef.current !== null) {
      window.clearInterval(pollIntervalRef.current);
      pollIntervalRef.current = null;
    }
  }, []);

  const clearRecoveryTimers = useCallback(() => {
    if (reverifyTimerRef.current !== null) {
      window.clearTimeout(reverifyTimerRef.current);
      reverifyTimerRef.current = null;
    }
    if (reverifyCountdownIntervalRef.current !== null) {
      window.clearInterval(reverifyCountdownIntervalRef.current);
      reverifyCountdownIntervalRef.current = null;
    }
    setReverifyCountdownSec(null);
  }, []);

  const fetchControlPlaneState = useCallback(async () => {
    try {
      const res = await fetch('/api/state');
      if (!res.ok) return;
      const data = (await res.json()) as ControlPlaneState;
      setState(data);
    } catch {
      // Preserve last known state on transient network failure
    }
  }, []);

  // Poll GET /api/state every 2 seconds
  useEffect(() => {
    void fetchControlPlaneState();
    const id = window.setInterval(() => {
      void fetchControlPlaneState();
    }, 2000);
    return () => window.clearInterval(id);
  }, [fetchControlPlaneState]);

  // 1s clock for live MTTR stopwatch
  useEffect(() => {
    const id = window.setInterval(() => setNowMs(Date.now()), 1000);
    return () => window.clearInterval(id);
  }, []);

  const postBridgeTelemetry = useCallback(
    async (telemetryPayload: Record<string, unknown>) => {
      latestBridgeTelemetryRef.current = telemetryPayload;
      try {
        await fetch('/api/bridge/telemetry', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(telemetryPayload),
        });
        await fetchControlPlaneState();
      } catch {
        // Ignore transient ingest error
      }
    },
    [fetchControlPlaneState]
  );

  // Send control message to both hidden <iframe> and BroadcastChannel('shopdemo_ops')
  const sendToBridge = useCallback((message: Record<string, unknown>) => {
    const targetOrigin = activeTargetOriginRef.current;
    if (iframeRef.current?.contentWindow && targetOrigin) {
      try {
        iframeRef.current.contentWindow.postMessage(message, targetOrigin);
      } catch {
        // Cross-origin frame access handled gracefully
      }
    }
    if (channelRef.current) {
      try {
        channelRef.current.postMessage(message);
      } catch {
        // Ignore closed channel
      }
    }
  }, []);

  // Build simulated remote telemetry wrapped around real HTTP probe RTT
  const buildRemoteProbeTelemetry = useCallback(
    (probeLatencyMs: number, reachable: boolean, statusCode: number | null) => {
      const nowIso = new Date().toISOString();
      const ts = nowIso.slice(11, 19);
      const jitter = Math.round((Math.random() - 0.5) * 24);
      const phase = remoteFaultPhaseRef.current;
      const scenario = remoteScenarioRef.current;

      let p95Ms = Math.max(24, Math.min(240, probeLatencyMs > 0 ? probeLatencyMs : 82) + jitter);
      let errRatePct = reachable ? 0.3 : 1.4;
      let healthOk = reachable;
      let processes = [
        { name: 'api-gateway', pid: 4102, cpu_pct: 18.4, mem_pct: 32.1, status: 'running' },
        { name: 'report-worker', pid: 12389, cpu_pct: 14.2, mem_pct: 28.4, status: 'running' },
        { name: 'sync-agent', pid: 14820, cpu_pct: 9.6, mem_pct: 21.0, status: 'running' },
        { name: 'postgres-pool', pid: 2201, cpu_pct: 11.8, mem_pct: 41.2, status: 'running' },
      ];
      let logs = [
        {
          ts,
          level: 'INF',
          message: `HTTP probe ${statusCode ?? 'OK'} (${Math.round(p95Ms)}ms) checkout flow nominal`,
        },
      ];

      if (phase === 'initial') {
        p95Ms = Math.max(760, probeLatencyMs + 720) + jitter;
        errRatePct = 6.4;
        healthOk = false;
        processes = [
          { name: 'report-worker', pid: 12389, cpu_pct: 93.8, mem_pct: 64.2, status: 'high_cpu' },
          {
            name: 'sync-agent',
            pid: 14820,
            cpu_pct: scenario === 'two_stage' ? 81.4 : 11.2,
            mem_pct: 49.5,
            status: scenario === 'two_stage' ? 'high_cpu' : 'running',
          },
          { name: 'api-gateway', pid: 4102, cpu_pct: 29.1, mem_pct: 36.4, status: 'degraded' },
          { name: 'postgres-pool', pid: 2201, cpu_pct: 15.0, mem_pct: 42.0, status: 'running' },
        ];
        logs = [
          {
            ts,
            level: 'ERR',
            message: `Checkout timeout user=ops@shopdemo.io ip=10.24.18.92 token=sk_live_8492af p95=${Math.round(p95Ms)}ms`,
          },
          {
            ts,
            level: 'ERR',
            message: `Worker queue saturated: report-worker pid=12389 cpu=93.8%; checkout_error_rate=${errRatePct}%`,
          },
        ];
      } else if (phase === 'after_restart_worker') {
        if (scenario === 'two_stage') {
          p95Ms = 468 + Math.round((Math.random() - 0.5) * 20);
          errRatePct = 2.4;
          healthOk = true;
          processes = [
            { name: 'sync-agent', pid: 14820, cpu_pct: 88.6, mem_pct: 58.3, status: 'high_cpu' },
            { name: 'api-gateway', pid: 4102, cpu_pct: 21.5, mem_pct: 33.8, status: 'running' },
            { name: 'report-worker', pid: 12904, cpu_pct: 12.1, mem_pct: 24.0, status: 'restarted' },
            { name: 'postgres-pool', pid: 2201, cpu_pct: 13.4, mem_pct: 41.5, status: 'running' },
          ];
          logs = [
            {
              ts,
              level: 'WRN',
              message: `report-worker restarted (pid=12904), yet API latency remains elevated at ${Math.round(p95Ms)}ms`,
            },
            {
              ts,
              level: 'WRN',
              message: `High CPU contention observed on sync-agent (pid=14820 cpu=88.6%) blocking event loop`,
            },
          ];
        } else {
          p95Ms = 92 + jitter;
          errRatePct = 0.2;
          healthOk = true;
          logs = [
            {
              ts,
              level: 'INF',
              message: `report-worker restarted cleanly; latency recovered to ${Math.round(p95Ms)}ms`,
            },
          ];
        }
      }

      const topProc = [...processes].sort((a, b) => b.cpu_pct - a.cpu_pct)[0];
      const overallCpu = Math.min(99.5, Math.max(12, topProc.cpu_pct * 0.92));
      const reqCount = 320;
      const errorCount = Math.round((errRatePct / 100) * reqCount);

      return {
        service: 'shopdemo',
        component: 'remote-probe',
        timestamp: nowIso,
        window_sec: 2,
        metrics: {
          req_count: reqCount,
          error_count: errorCount,
          checkout_error_rate_pct: errRatePct,
          p50_ms: Math.round(p95Ms * 0.48),
          p95_ms: Math.round(p95Ms),
          cpu_pct: Math.round(overallCpu * 10) / 10,
          mem_pct: 61.4,
          health_ok: healthOk,
          top_process: {
            name: topProc.name,
            pid: topProc.pid,
            cpu_pct: topProc.cpu_pct,
          },
          processes,
        },
        processes,
        logs,
      };
    },
    []
  );

  // Measure real HTTP probe RTT and emit telemetry frame in Remote URL Probe Mode
  const runRemoteProbeTick = useCallback(async (): Promise<Record<string, unknown> | null> => {
    const url = activeTargetUrlRef.current;
    if (!url) return null;
    const parsed = parseSafeHttpUrl(url);
    if (!parsed) return null;

    let probeLatencyMs = 85;
    let reachable = true;
    let statusCode: number | null = 200;
    let detail = `${url} -> HTTP probe`;

    if (isDirectBrowserHost(parsed)) {
      const controller = new AbortController();
      const timeout = window.setTimeout(() => controller.abort(), 2500);
      const started = performance.now();
      try {
        await fetch(url, { mode: 'no-cors', cache: 'no-store', signal: controller.signal });
        window.clearTimeout(timeout);
        probeLatencyMs = Math.max(8, Math.round(performance.now() - started));
        reachable = true;
        detail = `Remote Probe ${url} (browser RTT ${probeLatencyMs}ms)`;
      } catch {
        window.clearTimeout(timeout);
        probeLatencyMs = Math.max(15, Math.round(performance.now() - started));
        reachable = false;
        statusCode = null;
        detail = `Remote Probe ${url} (local target offline — synthetic fallback stream active)`;
      }
    } else {
      try {
        const res = await fetch('/api/probe', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ targetUrl: url }),
        });
        const data = (await res.json()) as {
          reachable?: boolean;
          latencyMs?: number;
          statusCode?: number | null;
          detail?: string;
        };
        reachable = Boolean(data.reachable);
        probeLatencyMs = typeof data.latencyMs === 'number' ? data.latencyMs : 95;
        statusCode = data.statusCode ?? null;
        detail = data.detail || `Remote Probe ${url} (${probeLatencyMs}ms)`;
      } catch {
        reachable = false;
        detail = `Remote Probe ${url} (probe error — synthetic fallback active)`;
      }
    }

    setConnectionDetail(detail);
    const frame = buildRemoteProbeTelemetry(probeLatencyMs, reachable, statusCode);
    await postBridgeTelemetry(frame);
    return frame;
  }, [buildRemoteProbeTelemetry, postBridgeTelemetry]);

  // Handle incoming TELEMETRY_DATA from iframe postMessage or BroadcastChannel('shopdemo_ops')
  const handleIncomingBridgeMessage = useCallback(
    (rawMsg: unknown, channelSource: string) => {
      const telemetryPayload = extractTelemetryPayload(rawMsg);
      if (!telemetryPayload) return;

      if (fallbackTimerRef.current !== null) {
        window.clearTimeout(fallbackTimerRef.current);
        fallbackTimerRef.current = null;
      }

      if (connectionModeRef.current !== 'bridge_live') {
        connectionModeRef.current = 'bridge_live';
        setConnectionMode('bridge_live');
      }

      const urlLabel = activeTargetUrlRef.current || '';
      setConnectionDetail(`Live TELEMETRY_DATA stream via ${channelSource} (${urlLabel})`);
      void postBridgeTelemetry(telemetryPayload);
    },
    [postBridgeTelemetry]
  );

  // Register global window message listener & BroadcastChannel('shopdemo_ops')
  useEffect(() => {
    let channel: BroadcastChannel | null = null;
    if (typeof BroadcastChannel !== 'undefined') {
      channel = new BroadcastChannel(BRIDGE_CHANNEL_NAME);
      channelRef.current = channel;
      channel.onmessage = (event: MessageEvent) => {
        if (connectionModeRef.current === 'disconnected') return;
        handleIncomingBridgeMessage(event.data, 'BroadcastChannel');
      };
    }

    const onWindowMessage = (event: MessageEvent) => {
      if (connectionModeRef.current === 'disconnected') return;
      const expectedOrigin = activeTargetOriginRef.current;
      if (!expectedOrigin || event.origin !== expectedOrigin) return;
      handleIncomingBridgeMessage(event.data, 'iframe postMessage');
    };

    window.addEventListener('message', onWindowMessage);

    return () => {
      window.removeEventListener('message', onWindowMessage);
      if (channel) {
        channel.close();
      }
      channelRef.current = null;
      clearBridgeTimers();
      clearRecoveryTimers();
    };
  }, [clearBridgeTimers, clearRecoveryTimers, handleIncomingBridgeMessage]);

  const handleConnect = () => {
    const parsed = parseSafeHttpUrl(targetUrl);
    if (!parsed) {
      setConnectionDetail('Enter a valid http:// or https:// Target Service URL.');
      return;
    }

    const cleanUrl = parsed.toString();
    setTargetUrl(cleanUrl);
    try {
      window.localStorage.setItem(STORAGE_KEY_URL, cleanUrl);
    } catch {
      // Ignore storage failures
    }

    clearBridgeTimers();
    clearRecoveryTimers();
    latestBridgeTelemetryRef.current = null;
    remoteScenarioRef.current = 'nominal';
    remoteFaultPhaseRef.current = 'nominal';
    setRemoteScenarioLabel('nominal');

    activeTargetUrlRef.current = cleanUrl;
    activeTargetOriginRef.current = parsed.origin;
    setActiveTargetUrl(cleanUrl);
    setIframeMountKey((k) => k + 1);

    connectionModeRef.current = 'connecting';
    setConnectionMode('connecting');
    setConnectionDetail(
      `Mounted hidden iframe (${parsed.origin}) + BroadcastChannel("${BRIDGE_CHANNEL_NAME}"). Polling GET_TELEMETRY every 2s (4s fallback)...`
    );

    // Immediately query both iframe and BroadcastChannel
    window.setTimeout(() => {
      sendToBridge({ type: 'GET_TELEMETRY' });
    }, 150);

    // 4-second fallback timer if no TELEMETRY_DATA arrives (e.g. cross-origin restriction)
    fallbackTimerRef.current = window.setTimeout(() => {
      fallbackTimerRef.current = null;
      if (connectionModeRef.current !== 'bridge_live') {
        connectionModeRef.current = 'remote_probe';
        setConnectionMode('remote_probe');
        setConnectionDetail(
          `No bridge reply within 4s — switched to Remote URL Probe Mode for ${cleanUrl}`
        );
        void runRemoteProbeTick();
      }
    }, FALLBACK_TIMEOUT_MS);

    // 2-second loop: send GET_TELEMETRY when in connecting/bridge_live, or probe HTTP RTT in remote_probe
    pollIntervalRef.current = window.setInterval(() => {
      if (connectionModeRef.current === 'remote_probe') {
        void runRemoteProbeTick();
      } else {
        sendToBridge({ type: 'GET_TELEMETRY' });
      }
    }, POLL_INTERVAL_MS);
  };

  // --- Two-Stage Autonomous Recovery Execution ---
  const executeStepB = useCallback(
    async (incidentId: string, processName: string) => {
      setIsActionSubmitting(true);
      setActionError(null);
      try {
        const cleanProc = processName || 'sync-agent';
        sendToBridge({ type: 'KILL_PROCESS', name: cleanProc });

        if (connectionModeRef.current === 'remote_probe') {
          remoteFaultPhaseRef.current = 'resolved';
          remoteScenarioRef.current = 'nominal';
          setRemoteScenarioLabel('nominal');
        }

        const res = await fetch('/api/bridge/recovery', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            incidentId,
            step: 'step_b_kill',
            processName: cleanProc,
            logLine: `Action: Killing ${cleanProc} (KILL_PROCESS)...`,
          }),
        });
        if (!res.ok) {
          const errData = (await res.json()) as { error?: string };
          setActionError(errData.error || 'Step B KILL_PROCESS failed.');
        }

        if (connectionModeRef.current === 'remote_probe') {
          await runRemoteProbeTick();
        } else {
          sendToBridge({ type: 'GET_TELEMETRY' });
          await fetchControlPlaneState();
        }
      } catch (err) {
        setActionError(err instanceof Error ? err.message : 'Step B execution error.');
      } finally {
        setIsActionSubmitting(false);
      }
    },
    [fetchControlPlaneState, runRemoteProbeTick, sendToBridge]
  );

  const executeStepA = useCallback(
    async (incidentId: string) => {
      setIsActionSubmitting(true);
      setActionError(null);
      clearRecoveryTimers();

      try {
        // Step A: Send RESTART_WORKER to ShopDemo & log action
        sendToBridge({ type: 'RESTART_WORKER' });

        if (connectionModeRef.current === 'remote_probe') {
          remoteFaultPhaseRef.current = 'after_restart_worker';
        }

        const res = await fetch('/api/bridge/recovery', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            incidentId,
            step: 'step_a_restart',
            processName: 'report-worker',
            logLine: 'Action: Restarting report-worker...',
          }),
        });
        if (!res.ok) {
          const errData = (await res.json()) as { error?: string };
          setActionError(errData.error || 'Step A RESTART_WORKER failed.');
          setIsActionSubmitting(false);
          return;
        }
        await fetchControlPlaneState();

        // Wait 4 seconds while counting down and requesting updated TELEMETRY_DATA
        setReverifyCountdownSec(4);
        let remaining = 4;
        reverifyCountdownIntervalRef.current = window.setInterval(() => {
          remaining -= 1;
          if (remaining <= 0) {
            if (reverifyCountdownIntervalRef.current !== null) {
              window.clearInterval(reverifyCountdownIntervalRef.current);
              reverifyCountdownIntervalRef.current = null;
            }
            setReverifyCountdownSec(null);
          } else {
            setReverifyCountdownSec(remaining);
          }
          if (remaining === 1 && connectionModeRef.current !== 'remote_probe') {
            sendToBridge({ type: 'GET_TELEMETRY' });
          }
        }, 1000);

        reverifyTimerRef.current = window.setTimeout(() => {
          reverifyTimerRef.current = null;
          void (async () => {
            try {
              let telemetryToCheck: Record<string, unknown> | null =
                latestBridgeTelemetryRef.current;

              if (connectionModeRef.current === 'remote_probe') {
                telemetryToCheck = await runRemoteProbeTick();
              } else {
                sendToBridge({ type: 'GET_TELEMETRY' });
              }

              const checkRes = await fetch('/api/bridge/recovery', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                  incidentId,
                  step: 'step_b_recheck',
                  telemetry: telemetryToCheck,
                }),
              });

              const checkData = (await checkRes.json()) as {
                outcome?: string;
                incident?: { rca?: { stuck_process?: string } };
              };

              if (checkData.outcome === 'resolved' && connectionModeRef.current === 'remote_probe') {
                remoteFaultPhaseRef.current = 'resolved';
                remoteScenarioRef.current = 'nominal';
                setRemoteScenarioLabel('nominal');
              }

              await fetchControlPlaneState();
            } finally {
              setIsActionSubmitting(false);
              setReverifyCountdownSec(null);
            }
          })();
        }, 4000);
      } catch (err) {
        setActionError(err instanceof Error ? err.message : 'Step A execution error.');
        setIsActionSubmitting(false);
        setReverifyCountdownSec(null);
      }
    },
    [clearRecoveryTimers, fetchControlPlaneState, runRemoteProbeTick, sendToBridge]
  );

  // Automatic Two-Stage Recovery Trigger Effect
  const activeIncident = state?.activeIncident ?? null;
  useEffect(() => {
    if (!autoRecoverEnabled || !activeIncident) return;
    if (activeIncident.status === 'RESOLVED' || activeIncident.status === 'ESCALATED') return;
    if (activeIncident.rcaStatus === 'analyzing') return;

    // Trigger Step A once Pass #1 RCA completes
    if (
      activeIncident.status === 'CRITICAL' &&
      activeIncident.recoveryPhase === 'initial' &&
      !stepAAttemptedRef.current.has(activeIncident.id)
    ) {
      stepAAttemptedRef.current.add(activeIncident.id);
      void executeStepA(activeIncident.id);
      return;
    }

    // Trigger Step B once Pass #2 Gemini analysis identifies remaining high-CPU process
    if (
      activeIncident.status === 'STUBBORN_FAULT' &&
      activeIncident.safeguardState === 'escalated_kill_prompt' &&
      activeIncident.rca &&
      activeIncident.rca.passNumber >= 2 &&
      !stepBAttemptedRef.current.has(activeIncident.id)
    ) {
      stepBAttemptedRef.current.add(activeIncident.id);
      void executeStepB(activeIncident.id, activeIncident.rca.stuck_process || 'sync-agent');
    }
  }, [activeIncident, autoRecoverEnabled, executeStepA, executeStepB]);

  const handleRunGeminiRca = async (incidentId: string) => {
    setActionError(null);
    await fetch(`/api/incidents/${encodeURIComponent(incidentId)}/rca`, {
      method: 'POST',
    });
    await fetchControlPlaneState();
  };

  const handleReject = async (incidentId: string) => {
    clearRecoveryTimers();
    setIsActionSubmitting(true);
    setActionError(null);
    try {
      await fetch(`/api/incidents/${encodeURIComponent(incidentId)}/reject`, {
        method: 'POST',
      });
      await fetchControlPlaneState();
    } finally {
      setIsActionSubmitting(false);
    }
  };

  // Remote URL Probe Fault Simulator Controls (so Remote URL Probe Mode is immediately testable)
  const handleTriggerRemoteFault = async (scenario: RemoteFaultScenario) => {
    setActionError(null);
    remoteScenarioRef.current = scenario;
    remoteFaultPhaseRef.current = scenario === 'nominal' ? 'nominal' : 'initial';
    setRemoteScenarioLabel(scenario);

    if (connectionModeRef.current === 'disconnected') {
      const parsed = parseSafeHttpUrl(targetUrl) ?? new URL(DEFAULT_TARGET_URL);
      activeTargetUrlRef.current = parsed.toString();
      activeTargetOriginRef.current = parsed.origin;
      connectionModeRef.current = 'remote_probe';
      setConnectionMode('remote_probe');
      setConnectionDetail(`Remote URL Probe Mode (${parsed.toString()})`);
      clearBridgeTimers();
      pollIntervalRef.current = window.setInterval(() => {
        void runRemoteProbeTick();
      }, POLL_INTERVAL_MS);
    }

    if (connectionModeRef.current === 'remote_probe') {
      await runRemoteProbeTick();
    } else {
      const frame = buildRemoteProbeTelemetry(85, true, 200);
      await postBridgeTelemetry(frame);
    }
  };

  const mttrFormatted = formatElapsedMttr(
    activeIncident?.openedAt ?? null,
    activeIncident?.resolvedAt ?? null,
    nowMs
  );
  const accuracyPct =
    activeIncident?.rca?.confidence_score ?? state?.evaluation.avgConfidenceScore ?? 0;

  return (
    <div className="min-h-screen flex flex-col bg-obsidian">
      {/* Hidden Bridge Iframe pointing to exact Target Service URL */}
      {activeTargetUrl && (
        <iframe
          key={iframeMountKey}
          ref={iframeRef}
          src={activeTargetUrl}
          title="Target Service Telemetry Bridge"
          aria-hidden="true"
          tabIndex={-1}
          onLoad={() => sendToBridge({ type: 'GET_TELEMETRY' })}
          className="fixed -left-[9999px] top-0 w-px h-px opacity-0 pointer-events-none border-0"
        />
      )}

      <TopHeader
        targetUrl={targetUrl}
        onTargetUrlChange={setTargetUrl}
        onConnect={handleConnect}
        connectionMode={connectionMode}
        connectionDetail={connectionDetail}
        piiRedactedCount={state?.evaluation.totalPiiTokensRedacted ?? 0}
        accuracyPct={accuracyPct}
      />

      {/* Workspace Navigation & Remote Probe Fault Simulator */}
      <div className="bg-surface-container-low border-b border-outline-variant">
        <div className="max-w-[1440px] mx-auto px-gutter-xl py-2 flex flex-wrap items-center justify-between gap-gutter-md">
          <nav className="flex items-center gap-1" aria-label="Control plane views">
            <button
              type="button"
              onClick={() => setActiveTab('monitor')}
              className={`inline-flex items-center gap-2 px-3 py-1.5 rounded text-label-lg font-label transition-colors cursor-pointer whitespace-nowrap ${
                activeTab === 'monitor'
                  ? 'bg-surface-container-high text-on-surface border border-outline'
                  : 'text-on-surface-variant hover:text-on-surface border border-transparent'
              }`}
            >
              <Activity className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Live Monitor</span>
            </button>

            <button
              type="button"
              onClick={() => setActiveTab('audit')}
              className={`inline-flex items-center gap-2 px-3 py-1.5 rounded text-label-lg font-label transition-colors cursor-pointer whitespace-nowrap ${
                activeTab === 'audit'
                  ? 'bg-surface-container-high text-on-surface border border-outline'
                  : 'text-on-surface-variant hover:text-on-surface border border-transparent'
              }`}
            >
              <FileText className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Command &amp; Audit Log</span>
              {(state?.auditLog.length ?? 0) > 0 && (
                <span className="font-mono text-label-sm px-1.5 py-0.2 rounded bg-surface-container text-on-surface-variant tabular-nums">
                  {state?.auditLog.length}
                </span>
              )}
            </button>

            <button
              type="button"
              onClick={() => setActiveTab('evaluation')}
              className={`inline-flex items-center gap-2 px-3 py-1.5 rounded text-label-lg font-label transition-colors cursor-pointer whitespace-nowrap ${
                activeTab === 'evaluation'
                  ? 'bg-surface-container-high text-on-surface border border-outline'
                  : 'text-on-surface-variant hover:text-on-surface border border-transparent'
              }`}
            >
              <Cpu className="w-3.5 h-3.5" aria-hidden="true" />
              <span>AI Evaluation &amp; Cloud Architecture</span>
            </button>
          </nav>

          {/* Probe & Fault Injection Controls */}
          <div className="flex flex-wrap items-center gap-2">
            <span className="font-mono text-label-sm text-on-surface-variant hidden sm:inline">
              Probe Test ({remoteScenarioLabel}):
            </span>
            <button
              type="button"
              onClick={() => void handleTriggerRemoteFault('nominal')}
              className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded bg-surface-container border border-outline-variant hover:border-outline text-on-healthy-container font-mono text-label-sm cursor-pointer whitespace-nowrap"
            >
              <Play className="w-3 h-3" aria-hidden="true" />
              <span>Nominal Stream</span>
            </button>
            <button
              type="button"
              onClick={() => void handleTriggerRemoteFault('single_stage')}
              className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded bg-degraded-container/60 border border-degraded/40 hover:bg-degraded-container text-on-degraded-container font-mono text-label-sm cursor-pointer whitespace-nowrap"
            >
              <RotateCw className="w-3 h-3" aria-hidden="true" />
              <span>Single-Stage Fault</span>
            </button>
            <button
              type="button"
              onClick={() => void handleTriggerRemoteFault('two_stage')}
              className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded bg-critical-container/60 border border-critical/40 hover:bg-critical-container text-on-critical-container font-mono text-label-sm cursor-pointer whitespace-nowrap"
            >
              <AlertTriangle className="w-3 h-3" aria-hidden="true" />
              <span>Two-Stage Stubborn Fault</span>
            </button>
          </div>
        </div>
      </div>

      <main className="flex-1 max-w-[1440px] w-full mx-auto px-gutter-xl py-gutter-xl flex flex-col gap-gutter-xl">
        {activeTab === 'monitor' && (
          <>
            <KpiRow
              metrics={state?.latestMetrics ?? null}
              incidentStatus={activeIncident?.status ?? 'NOMINAL'}
              connectionMode={connectionMode}
            />

            <div className="grid grid-cols-1 lg:grid-cols-12 gap-gutter-xl items-start">
              <div className="lg:col-span-7 flex flex-col gap-gutter-xl">
                <TelemetryChart series={state?.history ?? []} windowSec={state?.windowSec ?? 2} />
                {(state?.latestProcesses.length ?? 0) > 0 && (
                  <ProcessesPanel
                    processes={state?.latestProcesses ?? []}
                    highlightedProcessName={activeIncident?.rca?.stuck_process ?? null}
                  />
                )}
                <IncidentTimeline
                  activeIncident={activeIncident}
                  pastIncidents={state?.pastIncidents ?? []}
                  selectedIncidentId={selectedTimelineIncidentId}
                  onSelectIncidentId={setSelectedTimelineIncidentId}
                />
              </div>

              <ActiveIncidentPanel
                incident={activeIncident}
                logs={state?.latestLogs ?? []}
                mttrFormatted={mttrFormatted}
                isRedacted={isRedacted}
                onToggleRedacted={() => setIsRedacted((prev) => !prev)}
                autoRecoverEnabled={autoRecoverEnabled}
                onToggleAutoRecover={() => setAutoRecoverEnabled((prev) => !prev)}
                reverifyCountdownSec={reverifyCountdownSec}
                onRunGeminiRca={handleRunGeminiRca}
                onTriggerStepA={(id) => void executeStepA(id)}
                onTriggerStepB={(id, proc) => void executeStepB(id, proc)}
                onReject={handleReject}
                isActionSubmitting={isActionSubmitting}
                actionError={actionError}
              />
            </div>
          </>
        )}

        {activeTab === 'audit' && <AuditLogView auditLog={state?.auditLog ?? []} />}

        {activeTab === 'evaluation' && state && (
          <EvaluationArchitectureView evaluation={state.evaluation} />
        )}
      </main>
    </div>
  );
}
