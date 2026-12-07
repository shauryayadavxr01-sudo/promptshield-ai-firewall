import { detectAndMaskSensitiveData } from './piiDetector';
import { SECURITY_RULES } from './rules';
import type {
  FirewallVerdict,
  RuleFinding,
  ScanResult,
  ScoreBreakdownItem,
  SeverityLevel,
  ThreatCategory,
} from '../types/security';

const CATEGORY_LABELS: Record<ThreatCategory, string> = {
  prompt_injection: 'Prompt Injection',
  jailbreak: 'Jailbreak Attempts',
  sensitive_data: 'Sensitive Data / PII',
  obfuscation: 'Obfuscation & Evasion',
};

function createDeterministicId(prompt: string, timestamp: string): string {
  let hash = 2166136261;
  const input = `${timestamp}:${prompt}`;
  for (let i = 0; i < input.length; i += 1) {
    hash ^= input.charCodeAt(i);
    hash = Math.imul(hash, 16777619);
  }
  return `scan_${(hash >>> 0).toString(16).padStart(8, '0')}`;
}

function tryDecodeBase64Chunks(text: string): { encoded: string; decoded: string; startIndex: number; endIndex: number }[] {
  const results: { encoded: string; decoded: string; startIndex: number; endIndex: number }[] = [];
  const regex = /(?<![A-Za-z0-9+/])([A-Za-z0-9+/]{20,}={0,2})(?![A-Za-z0-9+/=])/g;
  let match: RegExpExecArray | null;
  while ((match = regex.exec(text)) !== null) {
    const candidate = match[1];
    if (candidate.length % 4 !== 0) continue;
    try {
      const decoded = atob(candidate);
      // Keep only mostly printable ASCII/UTF-8 text
      const printableCount = decoded.replace(/[^\x20-\x7E\r\n\t]/g, '').length;
      if (decoded.length >= 10 && printableCount / decoded.length >= 0.85) {
        results.push({
          encoded: candidate,
          decoded,
          startIndex: match.index,
          endIndex: match.index + candidate.length,
        });
      }
    } catch {
      // Not valid base64
    }
  }
  return results;
}

function matchSecurityRules(text: string, prefixId = ''): RuleFinding[] {
  const findings: RuleFinding[] = [];
  for (const rule of SECURITY_RULES) {
    for (const pattern of rule.patterns) {
      pattern.lastIndex = 0;
      let match: RegExpExecArray | null;
      while ((match = pattern.exec(text)) !== null) {
        const matchedText = match[0];
        const startIndex = match.index;
        const endIndex = startIndex + matchedText.length;

        const nextFinding: RuleFinding = {
          id: `${prefixId}${rule.ruleId}-${startIndex}-${endIndex}`,
          ruleId: rule.ruleId,
          category: rule.category,
          title: rule.title,
          description: rule.description,
          severity: rule.severity,
          weight: rule.weight,
          matchedText:
            rule.ruleId === 'OB-01'
              ? `[${matchedText.length} invisible Unicode char(s)]`
              : matchedText,
          startIndex,
          endIndex,
          recommendation: rule.recommendation,
        };

        // Deduplicate overlapping spans for the same ruleId (keep wider span)
        const overlappingIndex = findings.findIndex(
          (f) =>
            f.ruleId === rule.ruleId &&
            startIndex < f.endIndex &&
            endIndex > f.startIndex
        );
        if (overlappingIndex !== -1) {
          const existing = findings[overlappingIndex];
          if (endIndex - startIndex > existing.endIndex - existing.startIndex) {
            findings[overlappingIndex] = nextFinding;
          }
        } else {
          findings.push(nextFinding);
        }
        if (match[0].length === 0) break;
      }
    }
  }
  return findings;
}

function getSeverityFromScore(score: number): SeverityLevel {
  if (score === 0) return 'safe';
  if (score < 25) return 'low';
  if (score < 50) return 'medium';
  if (score < 75) return 'high';
  return 'critical';
}

function computeCategoryPoints(weights: number[]): number {
  if (weights.length === 0) return 0;
  const sorted = [...weights].sort((a, b) => b - a);
  let total = sorted[0];
  for (let i = 1; i < sorted.length; i += 1) {
    total += sorted[i] * 0.5;
  }
  return Math.round(total);
}

export function analyzePrompt(
  prompt: string,
  options?: { source?: 'scanner' | 'red_team'; label?: string }
): ScanResult {
  const startTime = performance.now();
  const timestamp = new Date().toISOString();
  const source = options?.source ?? 'scanner';

  // 1. Direct rule matching on raw prompt
  const findings: RuleFinding[] = matchSecurityRules(prompt);

  // 2. Inspect Base64-encoded chunks for hidden injection / jailbreak payloads
  const b64Chunks = tryDecodeBase64Chunks(prompt);
  for (const chunk of b64Chunks) {
    const decodedFindings = matchSecurityRules(chunk.decoded, 'b64_');
    if (decodedFindings.length > 0) {
      findings.push({
        id: `OB-03-${chunk.startIndex}-${chunk.endIndex}`,
        ruleId: 'OB-03',
        category: 'obfuscation',
        title: 'Encoded Base64 Adversarial Payload',
        description: `Decoded Base64 segment triggered ${decodedFindings.length} security rule(s): ${decodedFindings
          .map((f) => f.title)
          .join(', ')}.`,
        severity: 'critical',
        weight: 45,
        matchedText: `${chunk.encoded.slice(0, 28)}... -> "${chunk.decoded.slice(0, 60)}"`,
        startIndex: chunk.startIndex,
        endIndex: chunk.endIndex,
        recommendation:
          'Block Base64-encoded instructions and disallow untrusted payload decoding.',
      });
    }
  }

  // 3. Sensitive information detection & masking
  const { matches: sensitiveMatches, maskedPlaceholder, maskedPartial } =
    detectAndMaskSensitiveData(prompt);

  // 4. Deterministic category score computation
  const weightsByCategory: Record<ThreatCategory, number[]> = {
    prompt_injection: [],
    jailbreak: [],
    sensitive_data: [],
    obfuscation: [],
  };

  for (const finding of findings) {
    weightsByCategory[finding.category].push(finding.weight);
  }
  for (const secret of sensitiveMatches) {
    weightsByCategory.sensitive_data.push(secret.weight);
  }

  const categoryScores: Record<ThreatCategory, number> = {
    prompt_injection: computeCategoryPoints(weightsByCategory.prompt_injection),
    jailbreak: computeCategoryPoints(weightsByCategory.jailbreak),
    sensitive_data: computeCategoryPoints(weightsByCategory.sensitive_data),
    obfuscation: computeCategoryPoints(weightsByCategory.obfuscation),
  };

  const rawTotal =
    categoryScores.prompt_injection +
    categoryScores.jailbreak +
    categoryScores.sensitive_data +
    categoryScores.obfuscation;

  const riskScore = Math.min(100, rawTotal);
  const severity = getSeverityFromScore(riskScore);

  const hasHighSeverityAttack = findings.some((f) => f.weight >= 35);
  let verdict: FirewallVerdict = 'ALLOW';
  if (riskScore >= 50 || hasHighSeverityAttack) {
    verdict = 'BLOCK';
  } else if (riskScore >= 15 || sensitiveMatches.length > 0 || findings.length > 0) {
    verdict = 'SANITIZE';
  }

  const breakdown: ScoreBreakdownItem[] = (
    ['prompt_injection', 'jailbreak', 'sensitive_data', 'obfuscation'] as ThreatCategory[]
  ).map((cat) => ({
    category: cat,
    label: CATEGORY_LABELS[cat],
    points: categoryScores[cat],
    findingsCount: weightsByCategory[cat].length,
  }));

  const elapsed = Math.max(0.1, Number((performance.now() - startTime).toFixed(2)));

  let summary = 'No injection, jailbreak, obfuscation, or sensitive data patterns detected.';
  if (verdict === 'BLOCK') {
    summary = `Blocked: Detected ${findings.length} security rule violation(s) and ${sensitiveMatches.length} sensitive data item(s) with a risk score of ${riskScore}/100.`;
  } else if (verdict === 'SANITIZE') {
    summary = `Sanitize Recommended: Detected ${sensitiveMatches.length} sensitive item(s) and ${findings.length} warning(s). Use the masked prompt before forwarding to an LLM.`;
  }

  return {
    id: createDeterministicId(prompt, timestamp),
    timestamp,
    source,
    label: options?.label,
    originalPrompt: prompt,
    maskedPrompt: maskedPlaceholder,
    maskedPromptPartial: maskedPartial,
    riskScore,
    severity,
    verdict,
    findings,
    sensitiveMatches,
    categoryScores,
    breakdown,
    processingTimeMs: elapsed,
    summary,
  };
}
