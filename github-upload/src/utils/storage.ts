import { detectAndMaskSensitiveData } from '../engine/piiDetector';
import type { RuleFinding, ScanResult, SensitiveMatch } from '../types/security';

const STORAGE_KEY = 'promptshield_scan_logs_v1';
const MAX_STORED_LOGS = 250;

/**
 * Strips all raw/unmasked sensitive values before writing a scan result to localStorage
 * so persisted security logs never leak PII, passwords, or API keys.
 */
export function sanitizeScanResultForStorage(result: ScanResult): ScanResult {
  const safePrompt = result.maskedPrompt;

  // Remap sensitive match offsets to their [REDACTED_*] placeholders inside safePrompt
  let searchCursor = 0;
  const safeSensitiveMatches: SensitiveMatch[] = result.sensitiveMatches.map((secret) => {
    const idx = safePrompt.indexOf(secret.placeholder, searchCursor);
    const startIndex = idx !== -1 ? idx : -1;
    const endIndex = idx !== -1 ? idx + secret.placeholder.length : -1;
    if (idx !== -1) {
      searchCursor = endIndex;
    }
    return {
      ...secret,
      originalValue: secret.placeholder,
      startIndex,
      endIndex,
      redactedInStorage: true,
    };
  });

  // Ensure rule findings also do not carry raw secrets in matchedText and align offsets
  const safeFindings: RuleFinding[] = result.findings.map((finding) => {
    const maskedSnippet = detectAndMaskSensitiveData(finding.matchedText).maskedPlaceholder;
    const idx =
      maskedSnippet.length > 0 && !maskedSnippet.startsWith('[')
        ? safePrompt.toLowerCase().indexOf(maskedSnippet.toLowerCase())
        : -1;
    return {
      ...finding,
      matchedText: maskedSnippet,
      startIndex: idx,
      endIndex: idx !== -1 ? idx + maskedSnippet.length : -1,
    };
  });

  return {
    ...result,
    originalPrompt: safePrompt,
    findings: safeFindings,
    sensitiveMatches: safeSensitiveMatches,
  };
}

export function loadScanLogs(): ScanResult[] {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    const sanitized = (parsed as ScanResult[]).map(sanitizeScanResultForStorage);
    // Re-persist scrubbed records if older unmasked entries existed
    const serializedSanitized = JSON.stringify(sanitized.slice(0, MAX_STORED_LOGS));
    if (serializedSanitized !== raw) {
      localStorage.setItem(STORAGE_KEY, serializedSanitized);
    }
    return sanitized;
  } catch {
    return [];
  }
}

export function saveScanLogs(logs: ScanResult[]): ScanResult[] {
  const sanitized = logs.slice(0, MAX_STORED_LOGS).map(sanitizeScanResultForStorage);
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(sanitized));
  } catch {
    // Ignore storage quota errors gracefully
  }
  return sanitized;
}

export function appendScanLog(entry: ScanResult, existing: ScanResult[]): ScanResult[] {
  return saveScanLogs([entry, ...existing]);
}

export function deleteScanLog(id: string, existing: ScanResult[]): ScanResult[] {
  const updated = existing.filter((item) => item.id !== id);
  return saveScanLogs(updated);
}

export function clearAllScanLogs(): ScanResult[] {
  return saveScanLogs([]);
}
