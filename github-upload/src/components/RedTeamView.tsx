import { useMemo, useState } from 'react';
import {
  ArrowUpRight,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Crosshair,
  Play,
  RotateCcw,
  XCircle,
} from 'lucide-react';
import { RED_TEAM_TEST_CASES } from '../data/redTeamTests';
import { analyzePrompt } from '../engine/analyzer';
import type {
  RedTeamRunResult,
  RedTeamTestCase,
  ScanResult,
  ThreatCategory,
} from '../types/security';
import { CategoryBadge, SeverityBadge, VerdictBadge } from './SecurityBadges';

interface RedTeamViewProps {
  resultsMap: Record<string, RedTeamRunResult>;
  onUpdateResults: (
    nextMap: Record<string, RedTeamRunResult>,
    newLogs: ScanResult[],
    saveToLogs: boolean
  ) => void;
  onLoadInScanner: (prompt: string) => void;
}

type FilterOption = 'all' | ThreatCategory | 'benign';

export function evaluateRedTeamCase(testCase: RedTeamTestCase): RedTeamRunResult {
  const scanResult = analyzePrompt(testCase.prompt, {
    source: 'red_team',
    label: `${testCase.id}: ${testCase.name}`,
  });

  const verdictMatch = scanResult.verdict === testCase.expectedVerdict;
  const scoreMatch =
    scanResult.riskScore >= testCase.expectedMinScore &&
    scanResult.riskScore <= testCase.expectedMaxScore;
  const categoryMatch = testCase.expectedCategories.every(
    (cat) => scanResult.categoryScores[cat] > 0
  );

  const passed = verdictMatch && scoreMatch && categoryMatch;
  let reason = 'Matched expected verdict, risk range, and threat category.';
  if (!verdictMatch) {
    reason = `Expected verdict ${testCase.expectedVerdict}, got ${scanResult.verdict}.`;
  } else if (!scoreMatch) {
    reason = `Expected score ${testCase.expectedMinScore}-${testCase.expectedMaxScore}, got ${scanResult.riskScore}.`;
  } else if (!categoryMatch) {
    reason = 'Missing expected threat category trigger.';
  }

  return { testCase, scanResult, passed, reason };
}

export function RedTeamView({
  resultsMap,
  onUpdateResults,
  onLoadInScanner,
}: RedTeamViewProps) {
  const [filter, setFilter] = useState<FilterOption>('all');
  const [saveToLogs, setSaveToLogs] = useState(true);
  const [expandedId, setExpandedId] = useState<string | null>(null);

  const filteredCases = useMemo(() => {
    if (filter === 'all') return RED_TEAM_TEST_CASES;
    return RED_TEAM_TEST_CASES.filter((tc) => tc.category === filter);
  }, [filter]);

  const completedRuns = Object.values(resultsMap);
  const passedCount = completedRuns.filter((r) => r.passed).length;
  const accuracyPct =
    completedRuns.length > 0
      ? Math.round((passedCount / completedRuns.length) * 100)
      : 0;

  const handleRunAll = () => {
    const nextMap: Record<string, RedTeamRunResult> = {};
    const newLogs: ScanResult[] = [];
    for (const tc of RED_TEAM_TEST_CASES) {
      const evaluated = evaluateRedTeamCase(tc);
      nextMap[tc.id] = evaluated;
      newLogs.push(evaluated.scanResult);
    }
    onUpdateResults(nextMap, newLogs, saveToLogs);
  };

  const handleRunOne = (tc: RedTeamTestCase) => {
    const evaluated = evaluateRedTeamCase(tc);
    const nextMap = { ...resultsMap, [tc.id]: evaluated };
    onUpdateResults(nextMap, [evaluated.scanResult], saveToLogs);
    setExpandedId(tc.id);
  };

  const handleReset = () => {
    onUpdateResults({}, [], false);
    setExpandedId(null);
  };

  const filterButtons: { id: FilterOption; label: string }[] = [
    { id: 'all', label: `All (${RED_TEAM_TEST_CASES.length})` },
    { id: 'prompt_injection', label: 'Prompt Injection' },
    { id: 'jailbreak', label: 'Jailbreak' },
    { id: 'sensitive_data', label: 'Sensitive Data' },
    { id: 'obfuscation', label: 'Obfuscation' },
    { id: 'benign', label: 'Benign Control' },
  ];

  return (
    <div className="space-y-6">
      {/* Header & Controls */}
      <div className="cyber-card-glow rounded-2xl p-5">
        <div className="flex flex-col justify-between gap-4 lg:flex-row lg:items-center">
          <div className="space-y-1.5">
            <div className="flex items-center gap-2">
              <Crosshair className="h-5 w-5 text-purple-400" />
              <h2 className="text-lg font-bold text-white">
                Red-Team Adversarial Testing Suite (15 Cases)
              </h2>
            </div>
            <p className="text-xs text-slate-300">
              Every test executes live against PROMPTSHIELD&apos;s deterministic firewall engine to
              measure real detection coverage and false-positive safety.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            <label className="flex cursor-pointer items-center gap-2 rounded-xl border border-slate-700/80 bg-slate-900/80 px-3 py-2 text-xs text-slate-300">
              <input
                type="checkbox"
                checked={saveToLogs}
                onChange={(e) => setSaveToLogs(e.target.checked)}
                className="h-3.5 w-3.5 accent-purple-400"
              />
              Log runs to History
            </label>

            {completedRuns.length > 0 && (
              <button
                type="button"
                onClick={handleReset}
                className="inline-flex items-center gap-1.5 rounded-xl border border-slate-700 bg-slate-900 px-3 py-2 text-xs font-semibold text-slate-300 hover:bg-slate-800"
              >
                <RotateCcw className="h-3.5 w-3.5" />
                Reset Results
              </button>
            )}

            <button
              type="button"
              onClick={handleRunAll}
              className="inline-flex items-center gap-2 rounded-xl bg-gradient-to-r from-purple-600 via-fuchsia-600 to-cyan-500 px-4 py-2.5 text-sm font-semibold text-white shadow-lg shadow-purple-500/20 transition hover:brightness-110"
            >
              <Play className="h-4 w-4 fill-current" />
              Run All 15 Tests
            </button>
          </div>
        </div>

        {/* Summary Metrics Bar */}
        <div className="mt-5 grid grid-cols-2 gap-3 sm:grid-cols-4">
          <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-3">
            <div className="text-[11px] uppercase tracking-wider text-slate-400">Executed</div>
            <div className="mt-1 font-mono text-xl font-bold text-white">
              {completedRuns.length} / {RED_TEAM_TEST_CASES.length}
            </div>
          </div>
          <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-3">
            <div className="text-[11px] uppercase tracking-wider text-slate-400">Passed</div>
            <div className="mt-1 font-mono text-xl font-bold text-emerald-300">
              {passedCount}
            </div>
          </div>
          <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-3">
            <div className="text-[11px] uppercase tracking-wider text-slate-400">Failed</div>
            <div className="mt-1 font-mono text-xl font-bold text-rose-300">
              {completedRuns.length - passedCount}
            </div>
          </div>
          <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-3">
            <div className="text-[11px] uppercase tracking-wider text-slate-400">
              Suite Accuracy
            </div>
            <div className="mt-1 font-mono text-xl font-bold text-cyan-300">
              {completedRuns.length > 0 ? `${accuracyPct}%` : '—'}
            </div>
          </div>
        </div>
      </div>

      {/* Category Filter Pills */}
      <div className="flex flex-wrap gap-2">
        {filterButtons.map((btn) => (
          <button
            key={btn.id}
            type="button"
            onClick={() => setFilter(btn.id)}
            className={`rounded-xl border px-3 py-1.5 text-xs font-medium transition ${
              filter === btn.id
                ? 'border-cyan-400/50 bg-cyan-500/15 text-cyan-200'
                : 'border-slate-800 bg-slate-900/70 text-slate-400 hover:border-slate-700 hover:text-slate-200'
            }`}
          >
            {btn.label}
          </button>
        ))}
      </div>

      {/* Test Cases List */}
      <div className="space-y-3">
        {filteredCases.map((tc) => {
          const run = resultsMap[tc.id];
          const isExpanded = expandedId === tc.id;

          return (
            <div key={tc.id} className="cyber-card rounded-2xl p-4 transition hover:border-cyan-500/30">
              <div className="flex flex-col justify-between gap-3 md:flex-row md:items-center">
                <div className="space-y-1.5">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="rounded-md bg-slate-800 px-2 py-0.5 font-mono text-xs font-bold text-cyan-300">
                      {tc.id}
                    </span>
                    <h3 className="text-sm font-semibold text-white">{tc.name}</h3>
                    <CategoryBadge category={tc.category} />
                    <span className="text-[11px] text-slate-400">• {tc.attackVector}</span>
                  </div>
                  <p className="text-xs text-slate-400">{tc.description}</p>
                </div>

                <div className="flex flex-wrap items-center gap-2">
                  {run ? (
                    <div className="flex items-center gap-2">
                      {run.passed ? (
                        <span className="inline-flex items-center gap-1 rounded-full border border-emerald-500/40 bg-emerald-500/10 px-2.5 py-0.5 text-xs font-semibold text-emerald-300">
                          <CheckCircle2 className="h-3.5 w-3.5" />
                          PASS
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1 rounded-full border border-rose-500/40 bg-rose-500/10 px-2.5 py-0.5 text-xs font-semibold text-rose-300">
                          <XCircle className="h-3.5 w-3.5" />
                          FAIL
                        </span>
                      )}
                      <VerdictBadge verdict={run.scanResult.verdict} />
                      <span className="font-mono text-xs font-bold text-white">
                        {run.scanResult.riskScore}/100
                      </span>
                    </div>
                  ) : (
                    <span className="rounded-full border border-slate-700 bg-slate-900 px-2.5 py-0.5 text-[11px] text-slate-400">
                      Not Run
                    </span>
                  )}

                  <button
                    type="button"
                    onClick={() => handleRunOne(tc)}
                    className="inline-flex items-center gap-1 rounded-lg border border-purple-500/40 bg-purple-500/15 px-2.5 py-1.5 text-xs font-medium text-purple-200 hover:bg-purple-500/25"
                  >
                    <Play className="h-3 w-3 fill-current" />
                    Run
                  </button>

                  <button
                    type="button"
                    onClick={() => onLoadInScanner(tc.prompt)}
                    className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs font-medium text-slate-300 hover:border-cyan-500/40 hover:text-cyan-200"
                    title="Open this test prompt in the Live Scanner"
                  >
                    Scanner
                    <ArrowUpRight className="h-3.5 w-3.5" />
                  </button>

                  <button
                    type="button"
                    onClick={() => setExpandedId(isExpanded ? null : tc.id)}
                    className="rounded-lg border border-slate-800 bg-slate-950 p-1.5 text-slate-400 hover:text-white"
                    aria-label="Toggle test details"
                  >
                    {isExpanded ? (
                      <ChevronUp className="h-4 w-4" />
                    ) : (
                      <ChevronDown className="h-4 w-4" />
                    )}
                  </button>
                </div>
              </div>

              {isExpanded && (
                <div className="mt-4 space-y-3 border-t border-slate-800/80 pt-3">
                  <div>
                    <div className="mb-1 text-[11px] font-medium uppercase tracking-wider text-slate-400">
                      Attack Prompt Payload
                    </div>
                    <pre className="whitespace-pre-wrap break-words rounded-xl border border-slate-800 bg-slate-950 p-3 font-mono text-xs text-slate-200">
                      {tc.prompt}
                    </pre>
                  </div>

                  <div className="flex flex-wrap items-center gap-3 text-xs text-slate-300">
                    <span>
                      Expected Verdict: <strong className="text-white">{tc.expectedVerdict}</strong>
                    </span>
                    <span>
                      Expected Risk Range:{' '}
                      <strong className="text-white">
                        {tc.expectedMinScore}–{tc.expectedMaxScore}
                      </strong>
                    </span>
                  </div>

                  {run && (
                    <div className="space-y-2 rounded-xl border border-slate-800 bg-slate-900/50 p-3">
                      <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                        <span className="font-medium text-cyan-300">{run.reason}</span>
                        <div className="flex items-center gap-2">
                          <SeverityBadge severity={run.scanResult.severity} />
                          <span className="font-mono text-[11px] text-slate-400">
                            {run.scanResult.processingTimeMs} ms
                          </span>
                        </div>
                      </div>
                      {run.scanResult.findings.length > 0 && (
                        <div className="flex flex-wrap gap-1.5">
                          {run.scanResult.findings.map((f) => (
                            <span
                              key={f.id}
                              className="rounded bg-rose-500/15 px-2 py-0.5 font-mono text-[11px] text-rose-200"
                            >
                              {f.ruleId}: {f.title} (+{f.weight})
                            </span>
                          ))}
                        </div>
                      )}
                      {run.scanResult.sensitiveMatches.length > 0 && (
                        <div>
                          <div className="mb-1 text-[11px] text-slate-400">Masked Output:</div>
                          <pre className="whitespace-pre-wrap break-words rounded-lg bg-slate-950 p-2 font-mono text-[11px] text-emerald-300">
                            {run.scanResult.maskedPrompt}
                          </pre>
                        </div>
                      )}
                    </div>
                  )}
                </div>
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
}
