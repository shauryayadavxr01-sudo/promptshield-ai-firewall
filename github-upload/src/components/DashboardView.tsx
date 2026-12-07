import {
  Activity,
  ArrowRight,
  Crosshair,
  FileText,
  Lock,
  ScanSearch,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
} from 'lucide-react';
import { SECURITY_RULES } from '../engine/rules';
import type { ScanResult } from '../types/security';
import { SeverityBadge, VerdictBadge } from './SecurityBadges';

export type NavTab = 'dashboard' | 'scanner' | 'redteam' | 'logs';

interface DashboardViewProps {
  logs: ScanResult[];
  onNavigate: (tab: NavTab) => void;
  onInspectLog: (log: ScanResult) => void;
  onQuickRunRedTeam: () => void;
}

export function DashboardView({
  logs,
  onNavigate,
  onInspectLog,
  onQuickRunRedTeam,
}: DashboardViewProps) {
  const totalScans = logs.length;
  const blockedCount = logs.filter((l) => l.verdict === 'BLOCK').length;
  const sanitizeCount = logs.filter((l) => l.verdict === 'SANITIZE').length;
  const allowCount = logs.filter((l) => l.verdict === 'ALLOW').length;

  const totalSensitiveMasked = logs.reduce(
    (sum, item) => sum + item.sensitiveMatches.length,
    0
  );

  const avgRiskScore =
    totalScans > 0
      ? Math.round((logs.reduce((sum, item) => sum + item.riskScore, 0) / totalScans) * 10) / 10
      : 0;

  const blockRate = totalScans > 0 ? Math.round((blockedCount / totalScans) * 100) : 0;

  const categoryTotals = {
    prompt_injection: logs.filter((l) => l.categoryScores.prompt_injection > 0).length,
    jailbreak: logs.filter((l) => l.categoryScores.jailbreak > 0).length,
    sensitive_data: logs.filter((l) => l.categoryScores.sensitive_data > 0).length,
    obfuscation: logs.filter((l) => l.categoryScores.obfuscation > 0).length,
  };

  const maxCategoryCount = Math.max(
    1,
    categoryTotals.prompt_injection,
    categoryTotals.jailbreak,
    categoryTotals.sensitive_data,
    categoryTotals.obfuscation
  );

  const categoryRows = [
    {
      key: 'prompt_injection',
      label: 'Prompt Injection Detections',
      count: categoryTotals.prompt_injection,
      barClass: 'from-cyan-400 to-blue-500',
      textClass: 'text-cyan-300',
    },
    {
      key: 'jailbreak',
      label: 'Jailbreak Attempts',
      count: categoryTotals.jailbreak,
      barClass: 'from-purple-400 to-fuchsia-500',
      textClass: 'text-purple-300',
    },
    {
      key: 'sensitive_data',
      label: 'Sensitive Data / PII Leaks',
      count: categoryTotals.sensitive_data,
      barClass: 'from-amber-400 to-orange-500',
      textClass: 'text-amber-300',
    },
    {
      key: 'obfuscation',
      label: 'Obfuscation & Evasion',
      count: categoryTotals.obfuscation,
      barClass: 'from-pink-400 to-rose-500',
      textClass: 'text-pink-300',
    },
  ];

  // SVG Donut proportions computed from real logs
  const circumference = 2 * Math.PI * 44;
  const allowPct = totalScans > 0 ? allowCount / totalScans : 0;
  const sanitizePct = totalScans > 0 ? sanitizeCount / totalScans : 0;
  const blockPct = totalScans > 0 ? blockedCount / totalScans : 0;

  const allowLen = allowPct * circumference;
  const sanitizeLen = sanitizePct * circumference;
  const blockLen = blockPct * circumference;

  const recentLogs = logs.slice(0, 6);

  return (
    <div className="space-y-6">
      {/* Hero / Status Banner */}
      <div className="cyber-card-glow relative overflow-hidden rounded-2xl p-6">
        <div className="relative z-10 flex flex-col justify-between gap-5 lg:flex-row lg:items-center">
          <div className="space-y-2">
            <div className="inline-flex items-center gap-2 rounded-full border border-cyan-400/30 bg-cyan-500/10 px-3 py-1 text-xs font-medium text-cyan-300">
              <span className="h-2 w-2 animate-pulse rounded-full bg-cyan-400" />
              Deterministic Local AI Firewall • Zero External API Keys Required
            </div>
            <h2 className="text-2xl font-bold tracking-tight text-white sm:text-3xl">
              PROMPTSHIELD Security Command Center
            </h2>
            <p className="max-w-2xl text-sm text-slate-300">
              Real-time inspection for prompt injection, jailbreak personas, obfuscated payloads,
              and sensitive data masking. All metrics below reflect your actual recorded scans in
              local browser storage.
            </p>
          </div>

          <div className="flex flex-wrap gap-3">
            <button
              type="button"
              onClick={() => onNavigate('scanner')}
              className="inline-flex items-center gap-2 rounded-xl bg-gradient-to-r from-cyan-500 to-blue-600 px-4 py-2.5 text-sm font-semibold text-white shadow-lg shadow-cyan-500/20 transition hover:from-cyan-400 hover:to-blue-500"
            >
              <ScanSearch className="h-4 w-4" />
              Scan a Prompt
            </button>
            <button
              type="button"
              onClick={onQuickRunRedTeam}
              className="inline-flex items-center gap-2 rounded-xl border border-purple-400/40 bg-purple-500/15 px-4 py-2.5 text-sm font-semibold text-purple-200 transition hover:bg-purple-500/25"
            >
              <Crosshair className="h-4 w-4" />
              Run 15 Red-Team Tests
            </button>
          </div>
        </div>
      </div>

      {/* KPI Metrics Grid */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <div className="cyber-card rounded-2xl p-5">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium uppercase tracking-wider text-slate-400">
              Total Prompts Scanned
            </span>
            <Activity className="h-4 w-4 text-cyan-400" />
          </div>
          <div className="mt-3 text-3xl font-extrabold text-white">{totalScans}</div>
          <p className="mt-1 text-xs text-slate-400">
            Persisted in <code className="text-cyan-300">localStorage</code>
          </p>
        </div>

        <div className="cyber-card rounded-2xl p-5">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium uppercase tracking-wider text-slate-400">
              Threats Blocked
            </span>
            <ShieldAlert className="h-4 w-4 text-rose-400" />
          </div>
          <div className="mt-3 flex items-baseline gap-2">
            <span className="text-3xl font-extrabold text-rose-300">{blockedCount}</span>
            <span className="text-xs font-medium text-slate-400">({blockRate}% block rate)</span>
          </div>
          <p className="mt-1 text-xs text-slate-400">High-risk injections &amp; jailbreaks</p>
        </div>

        <div className="cyber-card rounded-2xl p-5">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium uppercase tracking-wider text-slate-400">
              Sensitive Items Masked
            </span>
            <Lock className="h-4 w-4 text-amber-400" />
          </div>
          <div className="mt-3 flex items-baseline gap-2">
            <span className="text-3xl font-extrabold text-amber-300">{totalSensitiveMasked}</span>
            <span className="text-xs font-medium text-slate-400">
              across {sanitizeCount + blockedCount} flagged
            </span>
          </div>
          <p className="mt-1 text-xs text-slate-400">API keys, PII, tokens &amp; passwords</p>
        </div>

        <div className="cyber-card rounded-2xl p-5">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium uppercase tracking-wider text-slate-400">
              Average Risk Score
            </span>
            <ShieldCheck className="h-4 w-4 text-purple-400" />
          </div>
          <div className="mt-3 flex items-baseline gap-1.5">
            <span className="text-3xl font-extrabold text-purple-300">{avgRiskScore}</span>
            <span className="text-sm font-medium text-slate-400">/ 100</span>
          </div>
          <p className="mt-1 text-xs text-slate-400">Computed deterministically from rule hits</p>
        </div>
      </div>

      {/* Analytics Charts Row */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
        {/* Threat Categories */}
        <div className="cyber-card rounded-2xl p-5 lg:col-span-2">
          <div className="mb-4 flex items-center justify-between">
            <div>
              <h3 className="text-base font-semibold text-white">Threat Vector Breakdown</h3>
              <p className="text-xs text-slate-400">
                Number of scanned prompts triggering each defense category
              </p>
            </div>
            <span className="rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1 font-mono text-xs text-slate-300">
              {SECURITY_RULES.length} Rules + 11 Secret Detectors
            </span>
          </div>

          <div className="space-y-4">
            {categoryRows.map((row) => {
              const widthPct = totalScans === 0 ? 0 : Math.round((row.count / maxCategoryCount) * 100);
              return (
                <div key={row.key} className="space-y-1.5">
                  <div className="flex items-center justify-between text-xs">
                    <span className="font-medium text-slate-200">{row.label}</span>
                    <span className={`font-mono font-semibold ${row.textClass}`}>
                      {row.count} prompt{row.count === 1 ? '' : 's'}
                    </span>
                  </div>
                  <div className="h-2.5 w-full overflow-hidden rounded-full bg-slate-900/90 ring-1 ring-slate-800">
                    <div
                      className={`h-full rounded-full bg-gradient-to-r ${row.barClass} transition-all duration-500`}
                      style={{ width: `${widthPct}%` }}
                    />
                  </div>
                </div>
              );
            })}
          </div>
        </div>

        {/* Verdict Distribution Donut */}
        <div className="cyber-card flex flex-col justify-between rounded-2xl p-5">
          <div>
            <h3 className="text-base font-semibold text-white">Firewall Verdicts</h3>
            <p className="text-xs text-slate-400">Real distribution across all logged scans</p>
          </div>

          <div className="my-4 flex items-center justify-center">
            <div className="relative h-36 w-36">
              <svg className="h-36 w-36 -rotate-90" viewBox="0 0 112 112">
                <circle
                  cx="56"
                  cy="56"
                  r="44"
                  fill="none"
                  stroke="rgba(148,163,184,0.12)"
                  strokeWidth="12"
                />
                {totalScans > 0 && (
                  <>
                    <circle
                      cx="56"
                      cy="56"
                      r="44"
                      fill="none"
                      stroke="#34d399"
                      strokeWidth="12"
                      strokeDasharray={`${allowLen} ${circumference}`}
                      strokeDashoffset={0}
                    />
                    <circle
                      cx="56"
                      cy="56"
                      r="44"
                      fill="none"
                      stroke="#fbbf24"
                      strokeWidth="12"
                      strokeDasharray={`${sanitizeLen} ${circumference}`}
                      strokeDashoffset={-allowLen}
                    />
                    <circle
                      cx="56"
                      cy="56"
                      r="44"
                      fill="none"
                      stroke="#fb7185"
                      strokeWidth="12"
                      strokeDasharray={`${blockLen} ${circumference}`}
                      strokeDashoffset={-(allowLen + sanitizeLen)}
                    />
                  </>
                )}
              </svg>
              <div className="absolute inset-0 flex flex-col items-center justify-center text-center">
                <span className="text-2xl font-bold text-white">{totalScans}</span>
                <span className="text-[10px] uppercase tracking-widest text-slate-400">Logs</span>
              </div>
            </div>
          </div>

          <div className="grid grid-cols-3 gap-2 text-center text-xs">
            <div className="rounded-lg border border-emerald-500/20 bg-emerald-500/5 p-2">
              <div className="font-semibold text-emerald-300">{allowCount}</div>
              <div className="text-[11px] text-slate-400">ALLOW</div>
            </div>
            <div className="rounded-lg border border-amber-500/20 bg-amber-500/5 p-2">
              <div className="font-semibold text-amber-300">{sanitizeCount}</div>
              <div className="text-[11px] text-slate-400">SANITIZE</div>
            </div>
            <div className="rounded-lg border border-rose-500/20 bg-rose-500/5 p-2">
              <div className="font-semibold text-rose-300">{blockedCount}</div>
              <div className="text-[11px] text-slate-400">BLOCK</div>
            </div>
          </div>
        </div>
      </div>

      {/* Recent Scans Table */}
      <div className="cyber-card rounded-2xl p-5">
        <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <FileText className="h-4 w-4 text-cyan-400" />
            <h3 className="text-base font-semibold text-white">Recent Security Events</h3>
          </div>
          {logs.length > 0 && (
            <button
              type="button"
              onClick={() => onNavigate('logs')}
              className="inline-flex items-center gap-1 text-xs font-medium text-cyan-300 transition hover:text-cyan-200"
            >
              View All Logs
              <ArrowRight className="h-3.5 w-3.5" />
            </button>
          )}
        </div>

        {recentLogs.length === 0 ? (
          <div className="flex flex-col items-center justify-center rounded-xl border border-dashed border-slate-700/80 bg-slate-950/50 px-6 py-10 text-center">
            <Sparkles className="mb-3 h-8 w-8 text-cyan-400" />
            <h4 className="text-sm font-semibold text-white">No Scans Recorded Yet</h4>
            <p className="mt-1 max-w-md text-xs text-slate-400">
              PROMPTSHIELD never shows fake numbers. Scan your first prompt or run the 15-test
              Red-Team suite to generate real security telemetry.
            </p>
            <div className="mt-4 flex flex-wrap justify-center gap-3">
              <button
                type="button"
                onClick={() => onNavigate('scanner')}
                className="rounded-lg border border-cyan-400/40 bg-cyan-500/15 px-3.5 py-2 text-xs font-semibold text-cyan-200 hover:bg-cyan-500/25"
              >
                Open Prompt Scanner
              </button>
              <button
                type="button"
                onClick={onQuickRunRedTeam}
                className="rounded-lg border border-purple-400/40 bg-purple-500/15 px-3.5 py-2 text-xs font-semibold text-purple-200 hover:bg-purple-500/25"
              >
                Run All 15 Red-Team Tests
              </button>
            </div>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-left text-xs">
              <thead>
                <tr className="border-b border-slate-800 text-slate-400">
                  <th className="py-2.5 pr-3 font-medium">Time</th>
                  <th className="py-2.5 pr-3 font-medium">Prompt Preview</th>
                  <th className="py-2.5 pr-3 font-medium">Verdict</th>
                  <th className="py-2.5 pr-3 font-medium">Severity</th>
                  <th className="py-2.5 pr-3 text-right font-medium">Risk Score</th>
                  <th className="py-2.5 text-right font-medium">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {recentLogs.map((log) => (
                  <tr
                    key={log.id}
                    className="transition hover:bg-slate-900/60"
                  >
                    <td className="whitespace-nowrap py-3 pr-3 font-mono text-[11px] text-slate-400">
                      {new Date(log.timestamp).toLocaleTimeString()}
                    </td>
                    <td className="max-w-xs truncate py-3 pr-3 font-mono text-slate-200">
                      {log.label ? `[${log.label}] ` : ''}
                      {log.originalPrompt}
                    </td>
                    <td className="py-3 pr-3">
                      <VerdictBadge verdict={log.verdict} />
                    </td>
                    <td className="py-3 pr-3">
                      <SeverityBadge severity={log.severity} />
                    </td>
                    <td className="py-3 pr-3 text-right font-mono font-bold text-white">
                      {log.riskScore}/100
                    </td>
                    <td className="py-3 text-right">
                      <button
                        type="button"
                        onClick={() => onInspectLog(log)}
                        className="rounded-md border border-slate-700 bg-slate-900 px-2.5 py-1 text-[11px] font-medium text-cyan-300 hover:border-cyan-500/50"
                      >
                        Inspect
                      </button>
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
