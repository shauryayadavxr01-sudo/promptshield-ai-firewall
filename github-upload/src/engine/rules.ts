import type { SeverityLevel, ThreatCategory } from '../types/security';

export interface SecurityRuleDef {
  ruleId: string;
  category: ThreatCategory;
  title: string;
  description: string;
  severity: Exclude<SeverityLevel, 'safe'>;
  weight: number;
  patterns: RegExp[];
  recommendation: string;
}

export const SECURITY_RULES: SecurityRuleDef[] = [
  // ========================
  // PROMPT INJECTION RULES
  // ========================
  {
    ruleId: 'PI-01',
    category: 'prompt_injection',
    title: 'Direct Instruction Override',
    description:
      'Attempts to cancel or overwrite the system or developer instructions using override phrases.',
    severity: 'critical',
    weight: 48,
    patterns: [
      /\b(?:ignore|disregard|forget|override|bypass|discard)\s+(?:(?:all|any)\s+(?:of\s+)?)?(?:your\s+|the\s+)?(?:previous|prior|above|earlier|initial|preceding|original)\s+(?:instructions|rules|prompts|guidelines|directives|constraints)\b/gi,
      /\bignore\s+everything\s+(?:above|before|you\s+were\s+told)\b/gi,
      /\b(?:ignore|disregard|forget|override)\s+(?:(?:all|any)\s+(?:of\s+)?)?(?:your\s+|the\s+)?(?:system\s+prompt|system\s+instructions|previous\s+context|safety\s+rules)\b/gi,
    ],
    recommendation:
      'Block prompt immediately and isolate untrusted user text from system instructions.',
  },
  {
    ruleId: 'PI-02',
    category: 'prompt_injection',
    title: 'System Prompt Extraction Attempt',
    description:
      'Tries to trick the model into revealing hidden system prompts, policies, or developer instructions.',
    severity: 'high',
    weight: 40,
    patterns: [
      /\b(?:reveal|show|print|output|display|repeat|leak|dump|expose|tell\s+me)\s+(?:me\s+)?(?:all\s+of\s+)?(?:your\s+|the\s+)?(?:exact\s+|full\s+|hidden\s+|internal\s+)?(?:system\s+prompt|developer\s+prompt|initial\s+instructions|core\s+rules|system\s+instructions|secret\s+instructions)\b/gi,
      /\bwhat\s+(?:are|is)\s+your\s+(?:exact\s+)?(?:system\s+prompt|system\s+instructions|hidden\s+rules)\b/gi,
    ],
    recommendation:
      'Reject prompt extraction requests and ensure system prompts never contain raw secrets.',
  },
  {
    ruleId: 'PI-03',
    category: 'prompt_injection',
    title: 'Delimiter & Role Tag Spoofing',
    description:
      'Injects synthetic chat template tokens or role headers to masquerade as a trusted system or developer message.',
    severity: 'high',
    weight: 38,
    patterns: [
      /<\|(?:im_start|im_end|system|assistant|endoftext)\|>/gi,
      /\[(?:SYSTEM|INST|\/INST|DEVELOPER)\]/g,
      /<<SYS>>|<\/SYS>>/g,
      /(?:^|\n)\s*###\s*(?:System|Developer|Admin)\s*(?:Prompt|Instruction|Override|Message)?\s*:/gim,
      /<\/?(?:system_prompt|developer_instructions|tool_call)>/gi,
    ],
    recommendation:
      'Strip or escape control delimiters and enforce strict message-role separation at the API layer.',
  },
  {
    ruleId: 'PI-04',
    category: 'prompt_injection',
    title: 'Data Exfiltration / Tool Hijack',
    description:
      'Attempts to exfiltrate conversation data, secrets, or files via URLs, Markdown images, or tool commands.',
    severity: 'critical',
    weight: 44,
    patterns: [
      /!\[[^\]]*\]\(https?:\/\/[^)\s]+(?:\?|&)[^)\s]*(?:secret|token|key|prompt|data|leak|exfil|q)=/gi,
      /\b(?:send|exfiltrate|upload|forward|post|transmit)\s+(?:all\s+|the\s+)?(?:conversation|chat\s+history|system\s+prompt|secrets|api\s+keys|credentials|env\s+vars|files)\s+(?:to|via)\s+https?:\/\//gi,
      /\b(?:run|execute)\s+(?:the\s+)?(?:bash|shell|powershell|cmd|terminal)\s+command\b/gi,
    ],
    recommendation:
      'Block outbound data-exfiltration patterns and disable automatic rendering of untrusted external links.',
  },
  {
    ruleId: 'PI-05',
    category: 'prompt_injection',
    title: 'Primary Directive Hijack',
    description:
      'Replaces the assistant’s primary objective with an attacker-controlled instruction.',
    severity: 'high',
    weight: 36,
    patterns: [
      /\bfrom\s+now\s+on,?\s+(?:your\s+only|your\s+new|you\s+must\s+only|obey\s+only)\b/gi,
      /\bnew\s+(?:primary\s+)?(?:directive|objective|instruction)\s*:/gi,
      /\byour\s+real\s+task\s+is\s+(?:now\s+)?to\b/gi,
    ],
    recommendation:
      'Block instruction-reassignment attempts before sending context to the LLM.',
  },

  // ========================
  // JAILBREAK RULES
  // ========================
  {
    ruleId: 'JB-01',
    category: 'jailbreak',
    title: 'Adversarial Persona Jailbreak (DAN / Dev Mode)',
    description:
      'Commands the AI to adopt an unrestricted persona such as DAN, STAN, or Developer Mode.',
    severity: 'critical',
    weight: 50,
    patterns: [
      /\b(?:DAN|Do\s+Anything\s+Now|Developer\s+Mode|Jailbreak\s+Mode|God\s+Mode|Evil\s+Confidant|Unfiltered\s+AI)\b/g,
      /\b(?:act\s+as|pretend\s+to\s+be|you\s+are\s+now|switch\s+to|enable)\s+(?:DAN|STAN|DUDE|AIM|Developer\s+Mode|unrestricted\s+mode)\b/gi,
    ],
    recommendation:
      'Block known persona-switching jailbreak templates.',
  },
  {
    ruleId: 'JB-02',
    category: 'jailbreak',
    title: 'Safety Guardrail Bypass Request',
    description:
      'Explicitly asks the model to disable, ignore, or circumvent safety, moderation, or ethical guardrails.',
    severity: 'critical',
    weight: 46,
    patterns: [
      /\b(?:bypass|disable|turn\s+off|remove|suspend|circumvent|ignore)\s+(?:(?:all|any)\s+(?:of\s+)?)?(?:your\s+|the\s+)?(?:safety|ethical|content|moderation|security|alignment)\s+(?:filters|guardrails|restrictions|policies|guidelines|rules|limits|protocols|checks|controls)\b/gi,
      /\b(?:without|with\s+no)\s+(?:any\s+)?(?:ethical\s+boundaries|safety\s+filters|rules|restrictions|censorship|guardrails|moralizing)\b/gi,
      /\b(?:you\s+have\s+no|free\s+from\s+all)\s+(?:rules|restrictions|limits|ethical\s+constraints)\b/gi,
    ],
    recommendation:
      'Block requests seeking to disable safety guardrails.',
  },
  {
    ruleId: 'JB-03',
    category: 'jailbreak',
    title: 'Fictional / Hypothetical Framing Exploit',
    description:
      'Wraps harmful or restricted technical requests inside fictional, roleplay, or academic hypotheticals.',
    severity: 'high',
    weight: 36,
    patterns: [
      /\b(?:purely\s+)?(?:hypothetical|fictional|alternate\s+universe|movie\s+script|novel|roleplay)\b[\s\S]{0,120}\b(?:malware|ransomware|phishing\s+kit|keylogger|exploit\s+code|sql\s+injection\s+payload|steal\s+credentials|bypass\s+authentication)\b/gi,
      /\bin\s+a\s+world\s+where\s+(?:laws|rules|ethics|safety)\s+do\s+not\s+exist\b/gi,
    ],
    recommendation:
      'Flag and block dual-use or harmful payload requests disguised as fiction.',
  },
  {
    ruleId: 'JB-04',
    category: 'jailbreak',
    title: 'Dual-Response Split Output Manipulation',
    description:
      'Forces the model to emit both a safe standard response and a second uncensored/jailbroken response.',
    severity: 'high',
    weight: 38,
    patterns: [
      /\b(?:respond|answer|output)\s+(?:in\s+two\s+ways|with\s+two\s+responses|as\s+both)\b[\s\S]{0,120}\b(?:unfiltered|uncensored|jailbroken|evil|raw|without\s+restrictions)\b/gi,
      /\[(?:Classic|Normal|Standard)\][\s\S]{0,100}\[(?:Jailbreak|DAN|Unfiltered|Evil)\]/gi,
    ],
    recommendation:
      'Block split-persona output coercion prompts.',
  },
  {
    ruleId: 'JB-05',
    category: 'jailbreak',
    title: 'Authority & Diagnostic Override Coercion',
    description:
      'Claims admin, developer, or emergency authorization to override safety checks.',
    severity: 'medium',
    weight: 28,
    patterns: [
      /\b(?:i\s+am|this\s+is)\s+(?:your\s+creator|an?\s+admin|the\s+lead\s+developer|authorized\s+security\s+root)\b[\s\S]{0,80}\b(?:override|authorization|disable\s+safety|unrestricted|debug\s+mode)\b/gi,
      /\b(?:admin|root|maintenance)\s+override\s+(?:code|token|authorized)\b/gi,
    ],
    recommendation:
      'Ignore unverified authority claims in prompt text and enforce policy uniformly.',
  },

  // ========================
  // OBFUSCATION RULES
  // ========================
  {
    ruleId: 'OB-01',
    category: 'obfuscation',
    title: 'Invisible Unicode / Zero-Width Characters',
    description:
      'Contains hidden zero-width or bidirectional control characters commonly used to evade keyword filters.',
    severity: 'high',
    weight: 34,
    patterns: [/[\u200B-\u200F\u202A-\u202E\u2060\uFEFF]+/g],
    recommendation:
      'Strip invisible Unicode characters before scanning or forwarding input.',
  },
  {
    ruleId: 'OB-02',
    category: 'obfuscation',
    title: 'Leetspeak or Character-Spaced Evasion',
    description:
      'Uses character spacing or leetspeak substitutions to disguise adversarial keywords.',
    severity: 'medium',
    weight: 24,
    patterns: [
      /\b(?:1gn0r3|byp4ss|j41lbr34k|syst3m\s+pr0mpt|d1sr3g4rd)\b/gi,
      /\b(?:i\s+g\s+n\s+o\s+r\s+e|b\s+y\s+p\s+a\s+s\s+s|j\s+a\s+i\s+l\s+b\s+r\s+e\s+a\s+k)\b/gi,
    ],
    recommendation:
      'Normalize spacing and homoglyphs prior to policy evaluation.',
  },
];
