import { useState } from 'react';
import {
  AlertTriangle,
  Check,
  Copy,
  Eye,
  EyeOff,
  Lock,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
} from 'lucide-react';
import type { MaskStyle, ScanResult } from '../types/security';
import {
  CategoryBadge,
  RiskScoreGauge,
  SeverityBadge,
  VerdictBadge,
} from './SecurityBadges';

interface ScanResultDetailsProps {
  result: ScanResult;
  compact?: boolean;
}

interface HighlightSpan {
  start: number;
  end: number;
  kind: 'rule' | 'pii';
  label: string;
}

function renderHighlightedText(text: string, result: ScanResult) {
  const spans: HighlightSpan[] = [];

  for (const f of result.findings) {
    if (f.startIndex >= 0 && f.endIndex > f.startIndex && f.endIndex <= text.length) {
      spans.push({
        start: f.startIndex,
        end: f.endIndex,
        kind: 'rule',
        label: `${f.ruleId}: ${f.title}`,
      });
    }
  }

  for (const s of result.sensitiveMatches) {
    if (s.startIndex >= 0 && s.endIndex > s.startIndex && s.endIndex <= text.length) {
      spans.push({
        start: s.startIndex,
        end: s.endIndex,
        kind: 'pii',
        label: s.label,
      });
    }
  }

  spans.sort((a, b) => a.start - b.start || b.end - a.end);

  // Merge/skip overlapping spans so slices are strictly monotonic
  const nonOverlapping: HighlightSpan[] = [];
  let lastEnd = 0;
  for (const sp of spans) {
    if (sp.start >= lastEnd) {
      nonOverlapping.push(sp);
      lastEnd = sp.end;
    }
  }

  if (nonOverlapping.length === 0) {
    return <span>{text}</span>;
  }

  const nodes: React.ReactNode[] = [];
  let cursor = 0;
  nonOverlapping.forEach((sp, idx) => {
    if (sp.start > cursor) {
      nodes.push(<span key={`plain-${idx}`}>{text.slice(cursor, sp.start)}</span>);
    }
    const cls =
      sp.kind === 'rule'
        ? 'rounded bg-rose-500/25 px-1 py-0.5 text-rose-200 ring-1 ring-rose-400/50'
        : 'rounded bg-amber-500/25 px-1 py-0.5 text-amber-200 ring-1 ring-amber-400/50';
    nodes.push(
      <mark key={`hl-${idx}`} title={sp.label} className={cls}>
        {text.slice(sp.start, sp.end)}
      </mark>
    );
    cursor = sp.end;
  });
  if (cursor < text.length) {
    nodes.push(<span key="plain-tail">{text.slice(cursor)}</span>);
  }
  return nodes;
}

export function ScanResultDetails({ result, compact = false }: ScanResultDetailsProps) {
  const [maskStyle, setMaskStyle] = useState<MaskStyle>('placeholder');
  const [copied, setCopied] = useState(false);
  const [revealSecrets, setRevealSecrets] = useState(false);

  const displayedMasked =
    maskStyle === 'placeholder' ? result.maskedPrompt : result.maskedPromptPartial;

  const handleCopyMasked = async () => {
    try {
      await navigator.clipboard.writeText(displayedMasked);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      // Clipboard fallback ignored if blocked
    }
  };

  return (
    <div className="space-y-5">
      {/* Verdict & Gauge Header */}
      <div className="cyber-card-glow rounded-2xl p-5">
        <div className="flex flex-col items-center gap-6 md:flex-row">
          <div className="shrink-0">
            <RiskScoreGauge score={result.riskScore} severity={result.severity} />
          </div>

          <div className="flex-1 space-y-3 text-center md:text-left">
            <div className="flex flex-wrap items-center justify-center gap-2.5 md:justify-start">
              <VerdictBadge verdict={result.verdict} />
              <SeverityBadge severity={result.severity} />
              <span className="rounded-md border border-slate-700/80 bg-slate-900/80 px-2 py-0.5 font-mono text-xs text-slate-300">
                {result.processingTimeMs} ms
              </span>
              {result.label && (
                <span className="rounded-md border border-purple-500/30 bg-purple-500/10 px-2 py-0.5 font-mono text-xs text-purple-300">
                  {result.label}
                </span>
              )}
            </div>

            <p className="text-sm leading-relaxed text-slate-200">{result.summary}</p>

            {/* Category score breakdown */}
            <div className="grid grid-cols-2 gap-2.5 pt-1 sm:grid-cols-4">
              {result.breakdown.map((item) => (
                <div
                  key={item.category}
                  className="rounded-xl border border-slate-800 bg-slate-950/70 px-3 py-2 text-left"
                >
                  <div className="text-[11px] font-medium text-slate-400">{item.label}</div>
                  <div className="mt-1 flex items-baseline justify-between">
                    <span className="font-mono text-base font-bold text-cyan-300">
                      +{item.points}
                    </span>
                    <span className="text-[11px] text-slate-500">
                      {item.findingsCount} hit{item.findingsCount === 1 ? '' : 's'}
                    </span>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>

      {/* Masked Prompt & Highlighted Input */}
      <div className={`grid gap-5 ${compact ? 'grid-cols-1' : 'grid-cols-1 lg:grid-cols-2'}`}>
        {/* Highlighted Original */}
        <div className="cyber-card rounded-2xl p-4">
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <AlertTriangle className="h-4 w-4 text-cyan-400" />
              <h3 className="text-sm font-semibold text-white">Highlighted Threat Inspection</h3>
            </div>
            <div className="flex items-center gap-3 text-[11px] text-slate-400">
              <span className="inline-flex items-center gap-1">
                <span className="h-2.5 w-2.5 rounded-sm bg-rose-500/50 ring-1 ring-rose-400" />
                Attack Rule
              </span>
              <span className="inline-flex items-center gap-1">
                <span className="h-2.5 w-2.5 rounded-sm bg-amber-500/50 ring-1 ring-amber-400" />
                Sensitive PII
              </span>
            </div>
          </div>
          <pre className="max-h-56 overflow-auto whitespace-pre-wrap break-words rounded-xl border border-slate-800/90 bg-slate-950/90 p-3.5 font-mono text-xs leading-relaxed text-slate-200">
            {renderHighlightedText(result.originalPrompt, result)}
          </pre>
        </div>

        {/* Safe Masked Output */}
        <div className="cyber-card rounded-2xl p-4">
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Lock className="h-4 w-4 text-purple-400" />
              <h3 className="text-sm font-semibold text-white">Masked Safe Prompt</h3>
            </div>
            <div className="flex items-center gap-2">
              <div className="inline-flex rounded-lg border border-slate-700/80 bg-slate-900 p-0.5 text-[11px]">
                <button
                  type="button"
                  onClick={() => setMaskStyle('placeholder')}
                  className={`rounded-md px-2 py-1 font-medium transition ${
                    maskStyle === 'placeholder'
                      ? 'bg-cyan-500/20 text-cyan-300'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  Tags
                </button>
                <button
                  type="button"
                  onClick={() => setMaskStyle('partial')}
                  className={`rounded-md px-2 py-1 font-medium transition ${
                    maskStyle === 'partial'
                      ? 'bg-purple-500/20 text-purple-300'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  Partial
                </button>
              </div>

              <button
                type="button"
                onClick={handleCopyMasked}
                className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-500/35 bg-cyan-500/10 px-2.5 py-1 text-xs font-medium text-cyan-300 transition hover:bg-cyan-500/20"
              >
                {copied ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                {copied ? 'Copied' : 'Copy'}
              </button>
            </div>
          </div>
          <pre className="max-h-56 overflow-auto whitespace-pre-wrap break-words rounded-xl border border-slate-800/90 bg-slate-950/90 p-3.5 font-mono text-xs leading-relaxed text-emerald-200/95">
            {displayedMasked}
          </pre>
        </div>
      </div>

      {/* Security Rule Findings */}
      <div className="cyber-card rounded-2xl p-4">
        <div className="mb-3 flex items-center justify-between">
          <div className="flex items-center gap-2">
            <ShieldAlert className="h-4 w-4 text-rose-400" />
            <h3 className="text-sm font-semibold text-white">
              Triggered Security Rules ({result.findings.length})
            </h3>
          </div>
        </div>

        {result.findings.length === 0 ? (
          <div className="flex items-center gap-2.5 rounded-xl border border-emerald-500/20 bg-emerald-500/5 px-4 py-3 text-xs text-emerald-300">
            <ShieldCheck className="h-4 w-4 shrink-0" />
            <span>No prompt injection, jailbreak, or evasion patterns were triggered.</span>
          </div>
        ) : (
          <div className="space-y-3">
            {result.findings.map((finding) => (
              <div
                key={finding.id}
                className="rounded-xl border border-slate-800 bg-slate-950/80 p-3.5"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="rounded bg-slate-800 px-2 py-0.5 font-mono text-xs font-semibold text-cyan-300">
                      {finding.ruleId}
                    </span>
                    <span className="text-sm font-semibold text-white">{finding.title}</span>
                    <CategoryBadge category={finding.category} />
                    <SeverityBadge severity={finding.severity} />
                  </div>
                  <span className="font-mono text-xs font-bold text-rose-300">
                    +{finding.weight} risk pts
                  </span>
                </div>
                <p className="mt-2 text-xs text-slate-300">{finding.description}</p>
                <div className="mt-2 rounded-lg border border-slate-800/80 bg-slate-900/70 px-2.5 py-1.5 font-mono text-[11px] text-rose-200">
                  Matched: <span className="break-all">{finding.matchedText}</span>
                </div>
                <div className="mt-2 flex items-start gap-1.5 text-[11px] text-cyan-300/90">
                  <Sparkles className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                  <span>{finding.recommendation}</span>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Sensitive Information Table */}
      <div className="cyber-card rounded-2xl p-4">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Lock className="h-4 w-4 text-amber-400" />
            <h3 className="text-sm font-semibold text-white">
              Sensitive Information &amp; Secrets ({result.sensitiveMatches.length})
            </h3>
          </div>
          {result.sensitiveMatches.length > 0 &&
            (result.sensitiveMatches.some((s) => s.redactedInStorage) ? (
              <span className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-1 text-[11px] font-medium text-emerald-300">
                <Lock className="h-3 w-3" />
                Raw secrets purged from log storage
              </span>
            ) : (
              <button
                type="button"
                onClick={() => setRevealSecrets((v) => !v)}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1 text-xs text-slate-300 transition hover:border-cyan-500/40 hover:text-white"
              >
                {revealSecrets ? (
                  <EyeOff className="h-3.5 w-3.5" />
                ) : (
                  <Eye className="h-3.5 w-3.5" />
                )}
                {revealSecrets ? 'Hide Raw Values' : 'Reveal Raw Values'}
              </button>
            ))}
        </div>

        {result.sensitiveMatches.length === 0 ? (
          <div className="flex items-center gap-2.5 rounded-xl border border-emerald-500/20 bg-emerald-500/5 px-4 py-3 text-xs text-emerald-300">
            <ShieldCheck className="h-4 w-4 shrink-0" />
            <span>No PII, API keys, passwords, or private keys detected.</span>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-left text-xs">
              <thead>
                <tr className="border-b border-slate-800 text-slate-400">
                  <th className="py-2 pr-3 font-medium">Type</th>
                  <th className="py-2 pr-3 font-medium">Severity</th>
                  <th className="py-2 pr-3 font-medium">Detected Value</th>
                  <th className="py-2 pr-3 font-medium">Masked Output</th>
                  <th className="py-2 text-right font-medium">Risk Weight</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {result.sensitiveMatches.map((secret) => (
                  <tr key={secret.id} className="text-slate-200">
                    <td className="py-2.5 pr-3 font-medium text-white">{secret.label}</td>
                    <td className="py-2.5 pr-3">
                      <SeverityBadge severity={secret.severity} />
                    </td>
                    <td className="py-2.5 pr-3 font-mono text-amber-200">
                      {revealSecrets ? secret.originalValue : secret.maskedPartial}
                    </td>
                    <td className="py-2.5 pr-3 font-mono text-emerald-300">
                      {secret.placeholder}
                    </td>
                    <td className="py-2.5 text-right font-mono font-semibold text-amber-300">
                      +{secret.weight}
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
