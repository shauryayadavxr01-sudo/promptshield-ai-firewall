import { useMemo, useState } from 'react';
import {
  Download,
  FileSpreadsheet,
  History,
  Search,
  Trash2,
} from 'lucide-react';
import type { FirewallVerdict, ScanResult } from '../types/security';
import { SeverityBadge, VerdictBadge } from './SecurityBadges';

interface SecurityLogsViewProps {
  logs: ScanResult[];
  onInspectLog: (log: ScanResult) => void;
  onDeleteLog: (id: string) => void;
  onClearLogs: () => void;
}

export function SecurityLogsView({
  logs,
  onInspectLog,
  onDeleteLog,
  onClearLogs,
}: SecurityLogsViewProps) {
  const [searchQuery, setSearchQuery] = useState('');
  const [verdictFilter, setVerdictFilter] = useState<'ALL' | FirewallVerdict>('ALL');
  const [sourceFilter, setSourceFilter] = useState<'all' | 'scanner' | 'red_team'>('all');
  const [confirmClear, setConfirmClear] = useState(false);

  const filteredLogs = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return logs.filter((log) => {
      if (verdictFilter !== 'ALL' && log.verdict !== verdictFilter) return false;
      if (sourceFilter !== 'all' && log.source !== sourceFilter) return false;
      if (!q) return true;
      const inPrompt = log.originalPrompt.toLowerCase().includes(q);
      const inLabel = (log.label ?? '').toLowerCase().includes(q);
      const inRules = log.findings.some(
        (f) => f.ruleId.toLowerCase().includes(q) || f.title.toLowerCase().includes(q)
      );
      return inPrompt || inLabel || inRules;
    });
  }, [logs, searchQuery, verdictFilter, sourceFilter]);

  const handleExportJSON = () => {
    const blob = new Blob([JSON.stringify(filteredLogs, null, 2)], {
      type: 'application/json',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `promptshield-logs-${new Date().toISOString().slice(0, 10)}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleExportCSV = () => {
    const headers = [
      'id',
      'timestamp',
      'source',
      'verdict',
      'severity',
      'riskScore',
      'rulesTriggered',
      'sensitiveItems',
      'maskedPrompt',
    ];
    const escapeCsv = (val: string | number) =>
      `"${String(val).replace(/"/g, '""').replace(/\r?\n/g, ' ')}"`;

    const rows = filteredLogs.map((l) =>
      [
        l.id,
        l.timestamp,
        l.source,
        l.verdict,
        l.severity,
        l.riskScore,
        l.findings.map((f) => f.ruleId).join(';'),
        l.sensitiveMatches.length,
        l.maskedPrompt,
      ]
        .map(escapeCsv)
        .join(',')
    );

    const csvContent = [headers.join(','), ...rows].join('\n');
    const blob = new Blob([csvContent], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `promptshield-logs-${new Date().toISOString().slice(0, 10)}.csv`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-5">
      {/* Controls */}
      <div className="cyber-card-glow rounded-2xl p-5">
        <div className="flex flex-col justify-between gap-4 lg:flex-row lg:items-center">
          <div className="flex items-center gap-2.5">
            <History className="h-5 w-5 text-cyan-400" />
            <div>
              <h2 className="text-lg font-bold text-white">
                Security Logs &amp; Scan History ({logs.length})
              </h2>
              <p className="text-xs text-slate-400">
                All scans are stored locally in your browser via <code className="text-cyan-300">localStorage</code>.
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              disabled={filteredLogs.length === 0}
              onClick={handleExportJSON}
              className="inline-flex items-center gap-1.5 rounded-xl border border-slate-700 bg-slate-900 px-3 py-2 text-xs font-medium text-slate-200 transition hover:border-cyan-500/40 disabled:cursor-not-allowed disabled:opacity-40"
            >
              <Download className="h-3.5 w-3.5 text-cyan-400" />
              Export JSON
            </button>
            <button
              type="button"
              disabled={filteredLogs.length === 0}
              onClick={handleExportCSV}
              className="inline-flex items-center gap-1.5 rounded-xl border border-slate-700 bg-slate-900 px-3 py-2 text-xs font-medium text-slate-200 transition hover:border-purple-500/40 disabled:cursor-not-allowed disabled:opacity-40"
            >
              <FileSpreadsheet className="h-3.5 w-3.5 text-purple-400" />
              Export CSV
            </button>

            {logs.length > 0 && (
              confirmClear ? (
                <div className="flex items-center gap-1.5">
                  <button
                    type="button"
                    onClick={() => {
                      onClearLogs();
                      setConfirmClear(false);
                    }}
                    className="rounded-xl border border-rose-500/60 bg-rose-500/20 px-3 py-2 text-xs font-semibold text-rose-200 hover:bg-rose-500/30"
                  >
                    Confirm Clear All
                  </button>
                  <button
                    type="button"
                    onClick={() => setConfirmClear(false)}
                    className="rounded-xl border border-slate-700 bg-slate-900 px-2.5 py-2 text-xs text-slate-300"
                  >
                    Cancel
                  </button>
                </div>
              ) : (
                <button
                  type="button"
                  onClick={() => setConfirmClear(true)}
                  className="inline-flex items-center gap-1.5 rounded-xl border border-rose-500/35 bg-rose-500/10 px-3 py-2 text-xs font-medium text-rose-300 hover:bg-rose-500/20"
                >
                  <Trash2 className="h-3.5 w-3.5" />
                  Clear All
                </button>
              )
            )}
          </div>
        </div>

        {/* Search & Filters */}
        <div className="mt-4 flex flex-col gap-3 md:flex-row md:items-center">
          <div className="relative flex-1">
            <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400" />
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Search prompts, rule IDs (e.g., PI-01, DAN), or labels..."
              className="w-full rounded-xl border border-slate-700/80 bg-[#040712] py-2 pl-9 pr-3 text-xs text-slate-100 placeholder-slate-500 outline-none focus:border-cyan-400/60"
            />
          </div>

          <div className="flex flex-wrap gap-1.5">
            {(['ALL', 'BLOCK', 'SANITIZE', 'ALLOW'] as const).map((v) => (
              <button
                key={v}
                type="button"
                onClick={() => setVerdictFilter(v)}
                className={`rounded-lg border px-2.5 py-1.5 text-xs font-medium transition ${
                  verdictFilter === v
                    ? 'border-cyan-400/50 bg-cyan-500/15 text-cyan-200'
                    : 'border-slate-800 bg-slate-900 text-slate-400 hover:text-slate-200'
                }`}
              >
                {v}
              </button>
            ))}
          </div>

          <select
            value={sourceFilter}
            onChange={(e) =>
              setSourceFilter(e.target.value as 'all' | 'scanner' | 'red_team')
            }
            className="rounded-xl border border-slate-700/80 bg-slate-900 px-3 py-1.5 text-xs text-slate-200 outline-none focus:border-cyan-400/60"
          >
            <option value="all">All Sources</option>
            <option value="scanner">Live Scanner</option>
            <option value="red_team">Red-Team Lab</option>
          </select>
        </div>
      </div>

      {/* Logs Table */}
      <div className="cyber-card rounded-2xl p-5">
        {filteredLogs.length === 0 ? (
          <div className="py-12 text-center text-sm text-slate-400">
            {logs.length === 0
              ? 'Your security log is empty. Run a prompt scan or the Red-Team suite to record real entries.'
              : 'No log entries match your current search or filters.'}
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-left text-xs">
              <thead>
                <tr className="border-b border-slate-800 text-slate-400">
                  <th className="py-2.5 pr-3 font-medium">Timestamp</th>
                  <th className="py-2.5 pr-3 font-medium">Source</th>
                  <th className="py-2.5 pr-3 font-medium">Prompt / Label</th>
                  <th className="py-2.5 pr-3 font-medium">Verdict</th>
                  <th className="py-2.5 pr-3 font-medium">Severity</th>
                  <th className="py-2.5 pr-3 text-right font-medium">Score</th>
                  <th className="py-2.5 pr-3 text-right font-medium">Findings</th>
                  <th className="py-2.5 text-right font-medium">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {filteredLogs.map((log) => (
                  <tr key={log.id} className="transition hover:bg-slate-900/60">
                    <td className="whitespace-nowrap py-3 pr-3 font-mono text-[11px] text-slate-400">
                      {new Date(log.timestamp).toLocaleString()}
                    </td>
                    <td className="whitespace-nowrap py-3 pr-3">
                      <span
                        className={`rounded-md px-2 py-0.5 text-[11px] font-medium ${
                          log.source === 'red_team'
                            ? 'bg-purple-500/15 text-purple-300'
                            : 'bg-cyan-500/15 text-cyan-300'
                        }`}
                      >
                        {log.source === 'red_team' ? 'Red-Team' : 'Scanner'}
                      </span>
                    </td>
                    <td className="max-w-xs truncate py-3 pr-3 font-mono text-slate-200">
                      {log.label ? `${log.label} — ` : ''}
                      {log.originalPrompt}
                    </td>
                    <td className="py-3 pr-3">
                      <VerdictBadge verdict={log.verdict} />
                    </td>
                    <td className="py-3 pr-3">
                      <SeverityBadge severity={log.severity} />
                    </td>
                    <td className="py-3 pr-3 text-right font-mono font-bold text-white">
                      {log.riskScore}
                    </td>
                    <td className="py-3 pr-3 text-right font-mono text-slate-300">
                      {log.findings.length}R / {log.sensitiveMatches.length}P
                    </td>
                    <td className="whitespace-nowrap py-3 text-right">
                      <div className="inline-flex items-center gap-1.5">
                        <button
                          type="button"
                          onClick={() => onInspectLog(log)}
                          className="rounded-md border border-slate-700 bg-slate-900 px-2.5 py-1 text-[11px] font-medium text-cyan-300 hover:border-cyan-500/50"
                        >
                          Inspect
                        </button>
                        <button
                          type="button"
                          onClick={() => onDeleteLog(log.id)}
                          aria-label="Delete log"
                          className="rounded-md border border-slate-800 bg-slate-950 p-1 text-slate-400 hover:border-rose-500/40 hover:text-rose-300"
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
