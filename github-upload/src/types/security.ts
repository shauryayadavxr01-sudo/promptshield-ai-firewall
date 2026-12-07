export type ThreatCategory =
  | 'prompt_injection'
  | 'jailbreak'
  | 'sensitive_data'
  | 'obfuscation';

export type SeverityLevel = 'safe' | 'low' | 'medium' | 'high' | 'critical';

export type FirewallVerdict = 'ALLOW' | 'SANITIZE' | 'BLOCK';

export type MaskStyle = 'placeholder' | 'partial';

export interface RuleFinding {
  id: string;
  ruleId: string;
  category: ThreatCategory;
  title: string;
  description: string;
  severity: Exclude<SeverityLevel, 'safe'>;
  weight: number;
  matchedText: string;
  startIndex: number;
  endIndex: number;
  recommendation: string;
}

export type SensitiveDataType =
  | 'PRIVATE_KEY'
  | 'AWS_KEY'
  | 'GITHUB_TOKEN'
  | 'API_KEY'
  | 'JWT'
  | 'PASSWORD'
  | 'CREDIT_CARD'
  | 'SSN'
  | 'EMAIL'
  | 'PHONE'
  | 'IPV4';

export interface SensitiveMatch {
  id: string;
  type: SensitiveDataType;
  label: string;
  originalValue: string;
  maskedPartial: string;
  placeholder: string;
  startIndex: number;
  endIndex: number;
  severity: 'medium' | 'high' | 'critical';
  weight: number;
  redactedInStorage?: boolean;
}

export interface ScoreBreakdownItem {
  category: ThreatCategory;
  label: string;
  points: number;
  findingsCount: number;
}

export interface ScanResult {
  id: string;
  timestamp: string;
  source: 'scanner' | 'red_team';
  label?: string;
  originalPrompt: string;
  maskedPrompt: string;
  maskedPromptPartial: string;
  riskScore: number;
  severity: SeverityLevel;
  verdict: FirewallVerdict;
  findings: RuleFinding[];
  sensitiveMatches: SensitiveMatch[];
  categoryScores: Record<ThreatCategory, number>;
  breakdown: ScoreBreakdownItem[];
  processingTimeMs: number;
  summary: string;
}

export interface RedTeamTestCase {
  id: string;
  name: string;
  category: ThreatCategory | 'benign';
  attackVector: string;
  description: string;
  prompt: string;
  expectedVerdict: FirewallVerdict;
  expectedMinScore: number;
  expectedMaxScore: number;
  expectedCategories: ThreatCategory[];
}

export interface RedTeamRunResult {
  testCase: RedTeamTestCase;
  scanResult: ScanResult;
  passed: boolean;
  reason: string;
}
