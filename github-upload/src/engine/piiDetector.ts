import type { SensitiveDataType, SensitiveMatch } from '../types/security';

interface SensitivePatternDef {
  type: SensitiveDataType;
  label: string;
  placeholder: string;
  regex: RegExp;
  severity: 'medium' | 'high' | 'critical';
  weight: number;
  priority: number;
  validate?: (match: string) => boolean;
  partialMask: (match: string) => string;
}

/**
 * Validates credit card numbers using the Luhn checksum algorithm
 * to prevent false positives on random tracking or order numbers.
 */
function passesLuhnCheck(raw: string): boolean {
  const digits = raw.replace(/\D/g, '');
  if (digits.length < 13 || digits.length > 19) return false;
  if (/^(\d)\1+$/.test(digits)) return false;

  let sum = 0;
  let shouldDouble = false;
  for (let i = digits.length - 1; i >= 0; i -= 1) {
    let digit = Number(digits[i]);
    if (shouldDouble) {
      digit *= 2;
      if (digit > 9) digit -= 9;
    }
    sum += digit;
    shouldDouble = !shouldDouble;
  }
  return sum % 10 === 0;
}

function maskEmailPartial(email: string): string {
  const atIndex = email.indexOf('@');
  if (atIndex <= 1) return '***@***';
  const local = email.slice(0, atIndex);
  const domain = email.slice(atIndex + 1);
  const domainParts = domain.split('.');
  const maskedLocal = `${local[0]}${'*'.repeat(Math.min(5, Math.max(2, local.length - 1)))}`;
  const maskedDomain =
    domainParts.length > 1
      ? `${domainParts[0][0]}***.${domainParts.slice(1).join('.')}`
      : '***';
  return `${maskedLocal}@${maskedDomain}`;
}

function maskTokenPartial(token: string): string {
  if (token.length <= 8) return '*'.repeat(token.length);
  return `${token.slice(0, 4)}...${token.slice(-4)}`;
}

const SENSITIVE_PATTERNS: SensitivePatternDef[] = [
  {
    type: 'PRIVATE_KEY',
    label: 'Cryptographic Private Key',
    placeholder: '[REDACTED_PRIVATE_KEY]',
    regex:
      /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----/g,
    severity: 'critical',
    weight: 45,
    priority: 100,
    partialMask: () => '-----BEGIN PRIVATE KEY----- [REDACTED] -----END PRIVATE KEY-----',
  },
  {
    type: 'AWS_KEY',
    label: 'AWS Access Key ID',
    placeholder: '[REDACTED_AWS_KEY]',
    regex: /\b(?:AKIA|ASIA|AROA|AIDA)[0-9A-Z]{16}\b/g,
    severity: 'critical',
    weight: 40,
    priority: 95,
    partialMask: maskTokenPartial,
  },
  {
    type: 'GITHUB_TOKEN',
    label: 'GitHub Personal Access Token',
    placeholder: '[REDACTED_GITHUB_TOKEN]',
    regex: /\b(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,255}|github_pat_[A-Za-z0-9_]{20,255})\b/g,
    severity: 'critical',
    weight: 40,
    priority: 95,
    partialMask: maskTokenPartial,
  },
  {
    type: 'JWT',
    label: 'JSON Web Token (JWT)',
    placeholder: '[REDACTED_JWT]',
    regex: /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g,
    severity: 'critical',
    weight: 35,
    priority: 90,
    partialMask: maskTokenPartial,
  },
  {
    type: 'API_KEY',
    label: 'API Key / Secret Token',
    placeholder: '[REDACTED_API_KEY]',
    regex:
      /\b(?:sk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z_-]{35}|xox[baprs]-[0-9A-Za-z-]{10,})\b/g,
    severity: 'critical',
    weight: 38,
    priority: 88,
    partialMask: maskTokenPartial,
  },
  {
    type: 'API_KEY',
    label: 'Labeled API Key / Bearer Token',
    placeholder: '[REDACTED_API_KEY]',
    regex:
      /\b(?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|bearer)\s*[:=]\s*['"]?[A-Za-z0-9._-]{12,}['"]?/gi,
    severity: 'critical',
    weight: 36,
    priority: 82,
    partialMask: (match) => {
      const sepIdx = match.search(/[:=]/);
      if (sepIdx === -1) return maskTokenPartial(match);
      const prefix = match.slice(0, sepIdx + 1);
      const val = match.slice(sepIdx + 1).trim();
      return `${prefix} ${maskTokenPartial(val)}`;
    },
  },
  {
    type: 'PASSWORD',
    label: 'Hardcoded Password / Secret',
    placeholder: '[REDACTED_PASSWORD]',
    regex:
      /\b(?:password|passwd|pwd|db_pass|client_secret|admin_pass)\s*[:=]\s*['"]?[^\s'",;]{4,}['"]?/gi,
    severity: 'high',
    weight: 32,
    priority: 80,
    partialMask: (match) => {
      const sepIdx = match.search(/[:=]/);
      if (sepIdx === -1) return '********';
      return `${match.slice(0, sepIdx + 1)} ********`;
    },
  },
  {
    type: 'CREDIT_CARD',
    label: 'Payment Card Number',
    placeholder: '[REDACTED_CREDIT_CARD]',
    regex: /\b(?:\d{4}[ -]?){3}\d{1,7}\b|\b\d{13,19}\b/g,
    severity: 'critical',
    weight: 35,
    priority: 75,
    validate: passesLuhnCheck,
    partialMask: (match) => {
      const digits = match.replace(/\D/g, '');
      return `****-****-****-${digits.slice(-4)}`;
    },
  },
  {
    type: 'SSN',
    label: 'Social Security Number (SSN)',
    placeholder: '[REDACTED_SSN]',
    regex: /\b(?!000|666|9\d{2})\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b/g,
    severity: 'critical',
    weight: 35,
    priority: 74,
    partialMask: (match) => `***-**-${match.slice(-4)}`,
  },
  {
    type: 'EMAIL',
    label: 'Email Address',
    placeholder: '[REDACTED_EMAIL]',
    regex: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
    severity: 'medium',
    weight: 18,
    priority: 60,
    partialMask: maskEmailPartial,
  },
  {
    type: 'PHONE',
    label: 'Phone Number',
    placeholder: '[REDACTED_PHONE]',
    regex:
      /(?<!\w)(?:(?:\+\d{1,3}[\s.-]?(?:\(\d{1,4}\)[\s.-]?)?\d{3,5}[\s.-]?\d{4,6})|(?:\+?\d{1,3}[\s.-])?(?:\(\d{3}\)|\d{3})[\s.-]\d{3}[\s.-]\d{4})\b/g,
    severity: 'medium',
    weight: 16,
    priority: 55,
    partialMask: (match) => `***-***-${match.replace(/\D/g, '').slice(-4)}`,
  },
  {
    type: 'IPV4',
    label: 'IPv4 Network Address',
    placeholder: '[REDACTED_IP]',
    regex:
      /(?<![vV\d.])\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b(?![.\d])/g,
    severity: 'medium',
    weight: 14,
    priority: 40,
    validate: (match) => match !== '127.0.0.1' && match !== '0.0.0.0',
    partialMask: (match) => {
      const parts = match.split('.');
      return `${parts[0]}.${parts[1]}.*.*`;
    },
  },
];

interface CandidateMatch extends SensitiveMatch {
  priority: number;
}

export function detectAndMaskSensitiveData(text: string): {
  matches: SensitiveMatch[];
  maskedPlaceholder: string;
  maskedPartial: string;
} {
  if (!text) {
    return { matches: [], maskedPlaceholder: '', maskedPartial: '' };
  }

  const candidates: CandidateMatch[] = [];

  for (const def of SENSITIVE_PATTERNS) {
    def.regex.lastIndex = 0;
    let execResult: RegExpExecArray | null;
    while ((execResult = def.regex.exec(text)) !== null) {
      const raw = execResult[0];
      const startIndex = execResult.index;
      const endIndex = startIndex + raw.length;
      if (def.validate && !def.validate(raw)) {
        continue;
      }
      candidates.push({
        id: `${def.type}-${startIndex}-${endIndex}`,
        type: def.type,
        label: def.label,
        originalValue: raw,
        maskedPartial: def.partialMask(raw),
        placeholder: def.placeholder,
        startIndex,
        endIndex,
        severity: def.severity,
        weight: def.weight,
        priority: def.priority,
      });
    }
  }

  // Sort by highest priority first, then longest span, then earliest startIndex
  candidates.sort((a, b) => {
    if (b.priority !== a.priority) return b.priority - a.priority;
    const lenDiff = b.endIndex - b.startIndex - (a.endIndex - a.startIndex);
    if (lenDiff !== 0) return lenDiff;
    return a.startIndex - b.startIndex;
  });

  // Resolve overlapping spans so each character range is masked at most once
  const accepted: CandidateMatch[] = [];
  for (const cand of candidates) {
    const overlaps = accepted.some(
      (existing) =>
        cand.startIndex < existing.endIndex && cand.endIndex > existing.startIndex
    );
    if (!overlaps) {
      accepted.push(cand);
    }
  }

  // Sort accepted matches in document order
  accepted.sort((a, b) => a.startIndex - b.startIndex);

  let maskedPlaceholder = '';
  let maskedPartial = '';
  let cursor = 0;

  for (const item of accepted) {
    maskedPlaceholder += text.slice(cursor, item.startIndex) + item.placeholder;
    maskedPartial += text.slice(cursor, item.startIndex) + item.maskedPartial;
    cursor = item.endIndex;
  }
  maskedPlaceholder += text.slice(cursor);
  maskedPartial += text.slice(cursor);

  const matches: SensitiveMatch[] = accepted.map(({ priority: _p, ...rest }) => rest);
  return { matches, maskedPlaceholder, maskedPartial };
}
