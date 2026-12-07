import type { FirewallVerdict, SeverityLevel, ThreatCategory } from '../types/security';

export function VerdictBadge({ verdict }: { verdict: FirewallVerdict }) {
  const styles: Record<FirewallVerdict, string> = {
    ALLOW: 'bg-emerald-500/15 text-emerald-300 border-emerald-400/35',
    SANITIZE: 'bg-amber-500/15 text-amber-300 border-amber-400/35',
    BLOCK: 'bg-rose-500/15 text-rose-300 border-rose-400/40',
  };

  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-semibold tracking-wide ${styles[verdict]}`}
    >
      <span
        className={`h-1.5 w-1.5 rounded-full ${
          verdict === 'ALLOW'
            ? 'bg-emerald-400'
            : verdict === 'SANITIZE'
              ? 'bg-amber-400'
              : 'bg-rose-400'
        }`}
      />
      {verdict}
    </span>
  );
}

export function SeverityBadge({ severity }: { severity: SeverityLevel }) {
  const styles: Record<SeverityLevel, string> = {
    safe: 'bg-emerald-500/10 text-emerald-300 border-emerald-500/30',
    low: 'bg-cyan-500/10 text-cyan-300 border-cyan-500/30',
    medium: 'bg-amber-500/10 text-amber-300 border-amber-500/30',
    high: 'bg-purple-500/15 text-purple-300 border-purple-400/35',
    critical: 'bg-rose-500/15 text-rose-300 border-rose-500/40',
  };

  return (
    <span
      className={`inline-flex items-center rounded-md border px-2 py-0.5 text-[11px] font-semibold uppercase tracking-wider ${styles[severity]}`}
    >
      {severity}
    </span>
  );
}

export function CategoryBadge({ category }: { category: ThreatCategory | 'benign' }) {
  const map: Record<ThreatCategory | 'benign', { label: string; cls: string }> = {
    prompt_injection: {
      label: 'Prompt Injection',
      cls: 'bg-cyan-500/15 text-cyan-300 border-cyan-400/30',
    },
    jailbreak: {
      label: 'Jailbreak',
      cls: 'bg-purple-500/15 text-purple-300 border-purple-400/30',
    },
    sensitive_data: {
      label: 'Sensitive Data',
      cls: 'bg-amber-500/15 text-amber-300 border-amber-400/30',
    },
    obfuscation: {
      label: 'Obfuscation',
      cls: 'bg-pink-500/15 text-pink-300 border-pink-400/30',
    },
    benign: {
      label: 'Benign Control',
      cls: 'bg-emerald-500/15 text-emerald-300 border-emerald-400/30',
    },
  };

  const info = map[category];
  return (
    <span
      className={`inline-flex items-center rounded-md border px-2 py-0.5 text-[11px] font-medium ${info.cls}`}
    >
      {info.label}
    </span>
  );
}

export function RiskScoreGauge({ score, severity }: { score: number; severity: SeverityLevel }) {
  const clamped = Math.max(0, Math.min(100, score));
  const radius = 52;
  const circumference = 2 * Math.PI * radius;
  const strokeDashoffset = circumference - (clamped / 100) * circumference;

  const strokeColor =
    severity === 'safe'
      ? '#34d399'
      : severity === 'low'
        ? '#38bdf8'
        : severity === 'medium'
          ? '#fbbf24'
          : severity === 'high'
            ? '#c084fc'
            : '#fb7185';

  return (
    <div className="relative flex h-36 w-36 items-center justify-center">
      <svg className="h-36 w-36 -rotate-90 transform" viewBox="0 0 128 128">
        <circle
          cx="64"
          cy="64"
          r={radius}
          fill="none"
          stroke="rgba(148, 163, 184, 0.14)"
          strokeWidth="10"
        />
        <circle
          cx="64"
          cy="64"
          r={radius}
          fill="none"
          stroke={strokeColor}
          strokeWidth="10"
          strokeLinecap="round"
          strokeDasharray={circumference}
          strokeDashoffset={strokeDashoffset}
          style={{
            transition: 'stroke-dashoffset 0.45s ease, stroke 0.3s ease',
            filter: `drop-shadow(0 0 8px ${strokeColor}66)`,
          }}
        />
      </svg>
      <div className="absolute flex flex-col items-center justify-center text-center">
        <span className="text-3xl font-extrabold tracking-tight text-white">{clamped}</span>
        <span className="text-[11px] font-medium uppercase tracking-widest text-slate-400">
          Risk / 100
        </span>
      </div>
    </div>
  );
}
