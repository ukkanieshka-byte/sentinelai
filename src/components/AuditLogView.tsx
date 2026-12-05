import React, { useState } from 'react';
import { Search, Terminal, CheckCircle2, Clock, AlertCircle } from 'lucide-react';
import type { CommandAuditEntry, CommandStatus } from '../types/telemetry';

interface AuditLogViewProps {
  auditLog: CommandAuditEntry[];
}

export const AuditLogView: React.FC<AuditLogViewProps> = ({ auditLog }) => {
  const [statusFilter, setStatusFilter] = useState<'all' | CommandStatus>('all');
  const [query, setQuery] = useState('');

  const filtered = auditLog.filter((entry) => {
    if (statusFilter !== 'all' && entry.status !== statusFilter) return false;
    if (!query.trim()) return true;
    const q = query.trim().toLowerCase();
    return (
      entry.id.toLowerCase().includes(q) ||
      entry.incidentId.toLowerCase().includes(q) ||
      entry.action.toLowerCase().includes(q) ||
      entry.service.toLowerCase().includes(q) ||
      (entry.output ?? '').toLowerCase().includes(q)
    );
  });

  return (
    <section className="flex flex-col gap-gutter-lg">
      <div className="bg-slate-card border border-outline-variant rounded-md p-gutter-lg flex flex-col gap-gutter-lg">
        <header className="flex flex-wrap items-center justify-between gap-gutter-md">
          <div className="flex flex-col gap-gutter-xs">
            <h2 className="font-headline text-headline-md text-on-surface">
              Command &amp; Audit Log
            </h2>
            <p className="font-body text-body-sm text-on-surface-variant">
              Immutable trail of human-approved remediations, SDK execution outputs, and
              post-recovery verification verdicts
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-gutter-sm">
            {/* Segmented Filter */}
            <div className="flex items-center gap-1 p-1 bg-surface-container-low border border-outline-variant rounded-md">
              {(['all', 'queued', 'dispatched', 'succeeded', 'failed'] as const).map((tab) => (
                <button
                  key={tab}
                  type="button"
                  onClick={() => setStatusFilter(tab)}
                  className={`px-2.5 py-1 text-label-sm font-label rounded transition-colors cursor-pointer capitalize whitespace-nowrap ${
                    statusFilter === tab
                      ? 'bg-surface-container-high text-on-surface border border-outline'
                      : 'text-on-surface-variant hover:text-on-surface border border-transparent'
                  }`}
                >
                  {tab}
                </button>
              ))}
            </div>

            {/* Search Input */}
            <label className="flex items-center gap-gutter-sm bg-surface-container-low border border-outline rounded px-gutter-md py-1.5 min-w-[220px] focus-within:border-primary">
              <Search className="w-3.5 h-3.5 text-on-surface-variant shrink-0" aria-hidden="true" />
              <input
                type="search"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Filter by ID, action, output..."
                aria-label="Filter command audit log"
                className="w-full bg-transparent border-0 p-0 text-on-surface font-mono text-mono-sm placeholder:text-on-surface-variant focus:ring-0 focus:outline-none"
              />
            </label>
          </div>
        </header>

        {filtered.length === 0 ? (
          <div className="bg-surface-container-low border border-outline-variant rounded p-8 flex flex-col items-center justify-center text-center gap-2">
            <Terminal className="w-6 h-6 text-on-surface-variant" aria-hidden="true" />
            <p className="font-title text-title-sm text-on-surface">
              {auditLog.length === 0
                ? 'No remediation commands logged yet'
                : 'No commands match the current filter'}
            </p>
            <p className="font-body text-body-sm text-on-surface-variant max-w-md">
              When an incident opens and an operator clicks Approve &amp; Execute Action, the
              dispatched command, PID output, and 2-window verification result appear here.
            </p>
          </div>
        ) : (
          <div className="overflow-x-auto border border-outline-variant rounded bg-surface-container-low">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-outline-variant bg-surface-container text-on-surface-variant font-mono text-label-sm">
                  <th className="py-2.5 px-3 font-medium whitespace-nowrap">Command ID</th>
                  <th className="py-2.5 px-3 font-medium whitespace-nowrap">Incident</th>
                  <th className="py-2.5 px-3 font-medium whitespace-nowrap">Target</th>
                  <th className="py-2.5 px-3 font-medium whitespace-nowrap">Action</th>
                  <th className="py-2.5 px-3 font-medium whitespace-nowrap">Human Approval</th>
                  <th className="py-2.5 px-3 font-medium whitespace-nowrap">Status</th>
                  <th className="py-2.5 px-3 font-medium">SDK Output / PID</th>
                  <th className="py-2.5 px-3 font-medium whitespace-nowrap">Verification</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-outline-variant font-mono text-mono-sm tabular-nums">
                {filtered.map((entry) => {
                  const statusTone =
                    entry.status === 'succeeded'
                      ? 'text-on-healthy-container'
                      : entry.status === 'failed'
                      ? 'text-on-critical-container'
                      : entry.status === 'dispatched'
                      ? 'text-on-primary-container'
                      : 'text-on-degraded-container';

                  const verifTone =
                    entry.verificationStatus === 'Verified & Resolved'
                      ? 'text-on-healthy-container'
                      : entry.verificationStatus === 'Partial Recovery' ||
                        entry.verificationStatus === 'Execution Failed'
                      ? 'text-on-critical-container'
                      : 'text-on-degraded-container';

                  return (
                    <tr
                      key={entry.id}
                      className="hover:bg-surface-container-high/40 transition-colors"
                    >
                      <td className="py-2.5 px-3 text-on-surface whitespace-nowrap">{entry.id}</td>
                      <td className="py-2.5 px-3 text-on-surface-variant whitespace-nowrap">
                        {entry.incidentId}
                      </td>
                      <td className="py-2.5 px-3 text-on-surface-variant whitespace-nowrap">
                        {entry.service}/{entry.component}
                      </td>
                      <td className="py-2.5 px-3 text-on-primary-container whitespace-nowrap">
                        {entry.action}
                      </td>
                      <td className="py-2.5 px-3 text-on-surface-variant whitespace-nowrap">
                        {entry.approvedAt.slice(11, 19)} UTC
                      </td>
                      <td className={`py-2.5 px-3 whitespace-nowrap ${statusTone}`}>
                        <span className="inline-flex items-center gap-1">
                          {entry.status === 'succeeded' ? (
                            <CheckCircle2 className="w-3.5 h-3.5" aria-hidden="true" />
                          ) : entry.status === 'failed' ? (
                            <AlertCircle className="w-3.5 h-3.5" aria-hidden="true" />
                          ) : (
                            <Clock className="w-3.5 h-3.5" aria-hidden="true" />
                          )}
                          <span>{entry.status}</span>
                        </span>
                      </td>
                      <td className="py-2.5 px-3 text-on-surface-variant max-w-sm truncate">
                        {entry.error ? entry.error : entry.output ?? 'Awaiting SDK poll...'}
                      </td>
                      <td className={`py-2.5 px-3 whitespace-nowrap ${verifTone}`}>
                        {entry.verificationStatus}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </section>
  );
};
