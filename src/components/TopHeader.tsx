import React from 'react';
import { Link2, ShieldCheck, Sparkles, Loader2 } from 'lucide-react';
import type { ConnectionMode } from '../types/telemetry';

interface TopHeaderProps {
  targetUrl: string;
  onTargetUrlChange: (url: string) => void;
  onConnect: () => void;
  connectionMode: ConnectionMode;
  connectionDetail: string | null;
  piiRedactedCount: number;
  accuracyPct: number;
}

export const TopHeader: React.FC<TopHeaderProps> = ({
  targetUrl,
  onTargetUrlChange,
  onConnect,
  connectionMode,
  connectionDetail,
  piiRedactedCount,
  accuracyPct,
}) => {
  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    onConnect();
  };

  const isConnecting = connectionMode === 'connecting';
  const isLiveBridge = connectionMode === 'bridge_live';
  const isRemoteProbe = connectionMode === 'remote_probe';

  const statusText = isLiveBridge
    ? 'Live Bridge Connected'
    : isRemoteProbe
    ? 'Remote URL Probe Mode'
    : isConnecting
    ? 'Connecting (4s timeout)...'
    : 'Disconnected';

  const statusDotClass = isLiveBridge
    ? 'bg-healthy'
    : isRemoteProbe
    ? 'bg-primary'
    : isConnecting
    ? 'bg-degraded'
    : 'bg-on-surface-variant';

  const statusTextClass = isLiveBridge
    ? 'text-on-healthy-container'
    : isRemoteProbe
    ? 'text-on-primary-container'
    : isConnecting
    ? 'text-on-degraded-container'
    : 'text-on-surface-variant';

  return (
    <header className="sticky top-0 z-20 bg-obsidian border-b border-outline-variant">
      <div className="max-w-[1440px] mx-auto px-gutter-xl py-gutter-md flex flex-wrap items-center justify-between gap-gutter-lg">
        {/* Brand Wordmark */}
        <div className="flex items-center gap-gutter-md shrink-0">
          <div className="w-8 h-8 rounded bg-surface-container border border-outline-variant flex items-center justify-center shrink-0">
            <svg width="18" height="18" viewBox="0 0 24 24" fill="none" aria-hidden="true">
              <path
                d="M12 2L4 5.5V11.5C4 16.8 7.4 21.6 12 23C16.6 21.6 20 16.8 20 11.5V5.5L12 2Z"
                className="stroke-primary"
                strokeWidth="1.75"
                strokeLinejoin="round"
              />
              <path
                d="M7.5 12H10L11.5 9L13.5 15L15 12H16.5"
                className="stroke-healthy"
                strokeWidth="1.75"
                strokeLinecap="round"
                strokeLinejoin="round"
              />
            </svg>
          </div>
          <span className="font-display text-headline-md text-on-surface tracking-tight whitespace-nowrap">
            SentinelAI
          </span>
        </div>

        {/* Target Service URL Connection Bar */}
        <div className="flex flex-col gap-1 flex-1 max-w-2xl min-w-[280px]">
          <form onSubmit={handleSubmit} className="flex flex-wrap items-center gap-gutter-sm">
            <label
              htmlFor="target-service-url-input"
              className="font-label text-label-sm text-on-surface-variant whitespace-nowrap shrink-0"
            >
              Target Service URL
            </label>
            <div className="flex items-center gap-gutter-sm bg-surface-container-low border border-outline rounded px-gutter-md py-1.5 flex-1 min-w-[200px] focus-within:border-primary transition-colors duration-state-change ease-state-change">
              <Link2 className="w-4 h-4 text-on-surface-variant shrink-0" aria-hidden="true" />
              <input
                id="target-service-url-input"
                type="url"
                value={targetUrl}
                onChange={(e) => onTargetUrlChange(e.target.value)}
                placeholder="https://shopdemo-app.example.com"
                aria-label="Target Service URL"
                className="w-full bg-transparent border-0 p-0 text-on-surface font-mono text-mono-sm placeholder:text-on-surface-variant focus:ring-0 focus:outline-none"
              />
            </div>
            <button
              type="submit"
              className="inline-flex items-center justify-center gap-gutter-xs px-gutter-lg py-1.5 rounded bg-primary text-on-primary border border-primary hover:bg-primary/90 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary/50 transition-colors duration-state-change ease-state-change cursor-pointer whitespace-nowrap shrink-0"
            >
              {isConnecting && <Loader2 className="w-3.5 h-3.5 animate-spin" aria-hidden="true" />}
              <span className="font-label text-label-lg">Connect</span>
            </button>
            <div
              role="status"
              className="inline-flex items-center gap-gutter-xs px-gutter-sm py-1 rounded bg-surface-container border border-outline-variant shrink-0"
            >
              <span
                aria-hidden="true"
                className={`inline-block w-2 h-2 rounded-full ${statusDotClass}`}
              />
              <span className={`font-mono text-label-sm whitespace-nowrap ${statusTextClass}`}>
                {statusText}
              </span>
            </div>
          </form>
          {connectionDetail && (
            <p className="font-mono text-label-sm text-on-surface-variant truncate">
              {connectionDetail}
            </p>
          )}
        </div>

        {/* Security & Model Indicators */}
        <div className="flex flex-wrap items-center gap-gutter-md shrink-0 text-on-surface-variant font-mono text-label-sm">
          <span className="inline-flex items-center gap-1.5 whitespace-nowrap tabular-nums">
            <ShieldCheck className="w-3.5 h-3.5 text-on-healthy-container shrink-0" aria-hidden="true" />
            <span>PII Scrubbed{piiRedactedCount > 0 ? ` · ${piiRedactedCount}` : ''}</span>
          </span>
          <span aria-hidden="true">·</span>
          <span className="inline-flex items-center gap-1.5 whitespace-nowrap tabular-nums">
            <Sparkles className="w-3.5 h-3.5 text-on-primary-container shrink-0" aria-hidden="true" />
            <span>Gemini{accuracyPct > 0 ? ` · ${accuracyPct}%` : ''}</span>
          </span>
        </div>
      </div>
    </header>
  );
};
