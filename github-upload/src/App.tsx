import { useEffect, useState } from 'react';
import {
  Crosshair,
  History,
  LayoutDashboard,
  ScanSearch,
  ShieldCheck,
  X,
} from 'lucide-react';
import { DashboardView, type NavTab } from './components/DashboardView';
import { PromptScannerView } from './components/PromptScannerView';
import { RedTeamView, evaluateRedTeamCase } from './components/RedTeamView';
import { ScanResultDetails } from './components/ScanResultDetails';
import { SecurityLogsView } from './components/SecurityLogsView';
import { RED_TEAM_TEST_CASES } from './data/redTeamTests';
import type { RedTeamRunResult, ScanResult } from './types/security';
import {
  appendScanLog,
  clearAllScanLogs,
  deleteScanLog,
  loadScanLogs,
  saveScanLogs,
} from './utils/storage';

export function App() {
  const [activeTab, setActiveTab] = useState<NavTab>('dashboard');
  const [logs, setLogs] = useState<ScanResult[]>(() => loadScanLogs());
  const [redTeamResults, setRedTeamResults] = useState<Record<string, RedTeamRunResult>>({});
  const [scannerPrefill, setScannerPrefill] = useState<{ prompt: string; nonce: number } | null>(
    null
  );
  const [inspectedLog, setInspectedLog] = useState<ScanResult | null>(null);

  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        setInspectedLog(null);
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, []);

  const handleScanComplete = (result: ScanResult, saveToLogs: boolean) => {
    if (!saveToLogs) return;
    setLogs((prev) => appendScanLog(result, prev));
  };

  const handleRedTeamUpdate = (
    nextMap: Record<string, RedTeamRunResult>,
    newLogs: ScanResult[],
    saveToLogs: boolean
  ) => {
    setRedTeamResults(nextMap);
    if (saveToLogs && newLogs.length > 0) {
      setLogs((prev) => saveScanLogs([...[...newLogs].reverse(), ...prev]));
    }
  };

  const handleQuickRunRedTeam = () => {
    const nextMap: Record<string, RedTeamRunResult> = {};
    const newLogs: ScanResult[] = [];
    for (const tc of RED_TEAM_TEST_CASES) {
      const evaluated = evaluateRedTeamCase(tc);
      nextMap[tc.id] = evaluated;
      newLogs.push(evaluated.scanResult);
    }
    handleRedTeamUpdate(nextMap, newLogs, true);
    setActiveTab('redteam');
  };

  const handleLoadInScanner = (prompt: string) => {
    setScannerPrefill({ prompt, nonce: Date.now() });
    setActiveTab('scanner');
  };

  const handleDeleteLog = (id: string) => {
    setLogs((prev) => deleteScanLog(id, prev));
    if (inspectedLog?.id === id) {
      setInspectedLog(null);
    }
  };

  const handleClearLogs = () => {
    setLogs(clearAllScanLogs());
    setInspectedLog(null);
  };

  const navItems: {
    id: NavTab;
    label: string;
    icon: typeof LayoutDashboard;
    badge?: number | string;
  }[] = [
    { id: 'dashboard', label: 'Dashboard', icon: LayoutDashboard },
    { id: 'scanner', label: 'Prompt Scanner', icon: ScanSearch },
    { id: 'redteam', label: 'Red-Team Lab', icon: Crosshair, badge: '15' },
    { id: 'logs', label: 'Security Logs', icon: History, badge: logs.length },
  ];

  return (
    <div className="cyber-grid-bg min-h-screen text-slate-100">
      <div className="mx-auto flex min-h-screen max-w-[1440px] flex-col lg:flex-row">
        {/* Sidebar (Desktop) */}
        <aside className="hidden w-64 shrink-0 flex-col border-r border-slate-800/80 bg-[#040713]/90 p-5 lg:flex">
          <div className="mb-8 flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-gradient-to-br from-cyan-500 to-purple-600 shadow-lg shadow-cyan-500/25">
              <ShieldCheck className="h-6 w-6 text-white" />
            </div>
            <div>
              <h1 className="bg-gradient-to-r from-cyan-300 via-sky-200 to-purple-300 bg-clip-text text-lg font-extrabold tracking-tight text-transparent">
                PROMPTSHIELD
              </h1>
              <p className="text-[11px] font-medium uppercase tracking-widest text-slate-400">
                AI Firewall v1.0
              </p>
            </div>
          </div>

          <nav className="flex-1 space-y-1.5">
            {navItems.map((item) => {
              const Icon = item.icon;
              const active = activeTab === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => setActiveTab(item.id)}
                  className={`flex w-full items-center justify-between rounded-xl px-3.5 py-2.5 text-sm font-medium transition ${
                    active
                      ? 'border border-cyan-400/35 bg-gradient-to-r from-cyan-500/15 to-purple-500/15 text-white shadow-sm'
                      : 'border border-transparent text-slate-400 hover:bg-slate-900/80 hover:text-slate-200'
                  }`}
                >
                  <span className="flex items-center gap-2.5">
                    <Icon
                      className={`h-4 w-4 ${active ? 'text-cyan-300' : 'text-slate-400'}`}
                    />
                    {item.label}
                  </span>
                  {item.badge !== undefined && (
                    <span
                      className={`rounded-full px-2 py-0.5 font-mono text-[11px] ${
                        active
                          ? 'bg-cyan-500/20 text-cyan-200'
                          : 'bg-slate-800 text-slate-400'
                      }`}
                    >
                      {item.badge}
                    </span>
                  )}
                </button>
              );
            })}
          </nav>

          <div className="mt-6 rounded-xl border border-slate-800 bg-slate-950/80 p-3.5 text-xs">
            <div className="flex items-center gap-2 font-semibold text-emerald-300">
              <span className="h-2 w-2 rounded-full bg-emerald-400" />
              Engine Online
            </div>
            <p className="mt-1.5 leading-relaxed text-slate-400">
              100% client-side deterministic rules. No external APIs or credentials leave your
              browser.
            </p>
          </div>
        </aside>

        {/* Main Column */}
        <div className="flex flex-1 flex-col">
          {/* Mobile / Tablet Header */}
          <header className="sticky top-0 z-20 border-b border-slate-800/80 bg-[#050814]/90 px-4 py-3 backdrop-blur-md lg:hidden">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2.5">
                <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-gradient-to-br from-cyan-500 to-purple-600">
                  <ShieldCheck className="h-4 w-4 text-white" />
                </div>
                <span className="bg-gradient-to-r from-cyan-300 to-purple-300 bg-clip-text text-base font-extrabold tracking-tight text-transparent">
                  PROMPTSHIELD
                </span>
              </div>
              <span className="rounded-full border border-emerald-500/35 bg-emerald-500/10 px-2.5 py-0.5 text-[11px] font-medium text-emerald-300">
                LOCAL FIREWALL
              </span>
            </div>

            <div className="mt-3 flex gap-1.5 overflow-x-auto pb-1">
              {navItems.map((item) => {
                const Icon = item.icon;
                const active = activeTab === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => setActiveTab(item.id)}
                    className={`inline-flex shrink-0 items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium ${
                      active
                        ? 'border border-cyan-400/40 bg-cyan-500/15 text-cyan-200'
                        : 'border border-slate-800 bg-slate-900 text-slate-400'
                    }`}
                  >
                    <Icon className="h-3.5 w-3.5" />
                    {item.label}
                  </button>
                );
              })}
            </div>
          </header>

          {/* Main Content */}
          <main className="flex-1 p-4 sm:p-6 lg:p-8">
            {activeTab === 'dashboard' && (
              <DashboardView
                logs={logs}
                onNavigate={setActiveTab}
                onInspectLog={setInspectedLog}
                onQuickRunRedTeam={handleQuickRunRedTeam}
              />
            )}
            {activeTab === 'scanner' && (
              <PromptScannerView
                prefillRequest={scannerPrefill}
                onScanComplete={handleScanComplete}
              />
            )}
            {activeTab === 'redteam' && (
              <RedTeamView
                resultsMap={redTeamResults}
                onUpdateResults={handleRedTeamUpdate}
                onLoadInScanner={handleLoadInScanner}
              />
            )}
            {activeTab === 'logs' && (
              <SecurityLogsView
                logs={logs}
                onInspectLog={setInspectedLog}
                onDeleteLog={handleDeleteLog}
                onClearLogs={handleClearLogs}
              />
            )}
          </main>
        </div>
      </div>

      {/* Inspect Log Modal */}
      {inspectedLog && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4 backdrop-blur-sm"
          onClick={() => setInspectedLog(null)}
        >
          <div
            className="max-h-[90vh] w-full max-w-4xl overflow-y-auto rounded-2xl border border-cyan-500/30 bg-[#060b1b] p-5 shadow-2xl"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="mb-4 flex items-center justify-between border-b border-slate-800 pb-3">
              <div>
                <h3 className="text-base font-bold text-white">Scan Inspection Report</h3>
                <p className="font-mono text-xs text-slate-400">
                  {inspectedLog.id} • {new Date(inspectedLog.timestamp).toLocaleString()}
                </p>
              </div>
              <button
                type="button"
                onClick={() => setInspectedLog(null)}
                className="rounded-lg border border-slate-700 bg-slate-900 p-1.5 text-slate-300 hover:text-white"
                aria-label="Close modal"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <ScanResultDetails result={inspectedLog} compact />
          </div>
        </div>
      )}
    </div>
  );
}

export default App;
