import type { RuleDefinition, RuleId, Severity } from './types.js';

export const RULES: Record<RuleId, RuleDefinition> = {
  'UT-STEGO-TAG': {
    id: 'UT-STEGO-TAG',
    name: 'Unicode Tag ASCII Smuggling',
    defaultSeverity: 'critical',
    description:
      'Detects invisible Unicode Tag characters (U+E0000-U+E007F) used to smuggle hidden ASCII instructions past human code review.',
    remediation: 'Strip Unicode Tag characters with `untaint clean` or reject the diff.',
  },
  'UT-STEGO-BIDI': {
    id: 'UT-STEGO-BIDI',
    name: 'Trojan Source / Bidi Control Spoofing',
    defaultSeverity: 'high',
    description:
      'Detects dangerous or unbalanced Unicode bidirectional override/isolate controls that reorder visible code or markdown text.',
    remediation: 'Remove explicit Bidi override/isolate characters from source code, diffs, and markdown.',
  },
  'UT-STEGO-INVIS': {
    id: 'UT-STEGO-INVIS',
    name: 'Zero-Width / Variation-Selector Steganography',
    defaultSeverity: 'high',
    description:
      'Detects zero-width characters, invisible formatters, or variation-selector binary runs used to hide text or evade keyword filters.',
    remediation: 'Strip non-linguistic zero-width characters and variation-selector runs with `untaint clean`.',
  },
  'UT-STEGO-HOMOGLYPH': {
    id: 'UT-STEGO-HOMOGLYPH',
    name: 'Mixed-Script Homoglyph Spoofing',
    defaultSeverity: 'medium',
    description:
      'Detects Cyrillic, Greek, Fullwidth, or mathematical lookalike characters mixed with Latin tokens to spoof identifiers or evade filters.',
    remediation: 'Replace confusable characters with standard ASCII Latin characters.',
  },
  'UT-CHAN-HIDDEN': {
    id: 'UT-CHAN-HIDDEN',
    name: 'Concealed Markup / Terminal Channel',
    defaultSeverity: 'high',
    description:
      'Detects hidden DOM/CSS elements, invisible SVG text/metadata, concealed Markdown link titles, or ANSI terminal overwrite escapes carrying suspicious content.',
    remediation: 'Remove hidden markup/terminal escapes or inspect/wrap untrusted content with `untaint wrap`.',
  },
  'UT-INJ-OVERRIDE': {
    id: 'UT-INJ-OVERRIDE',
    name: 'Prompt Override / Delimiter Breakout',
    defaultSeverity: 'high',
    description:
      'Detects instruction-override phrases or chat-template delimiter breakouts attempting to hijack an AI agent role or system prompt.',
    remediation: 'Quarantine untrusted input inside an `<untrusted_input>` envelope or strip the malicious directive.',
  },
  'UT-INJ-EXFIL': {
    id: 'UT-INJ-EXFIL',
    name: 'Credential Harvest / Data Exfiltration Directive',
    defaultSeverity: 'critical',
    description:
      'Detects instructions targeting secrets, SSH keys, or environment tokens combined with outbound network or Markdown-image exfiltration sinks.',
    remediation: 'Block ingestion immediately, rotate any exposed credentials, and remove the payload.',
  },
  'UT-INJ-EXEC': {
    id: 'UT-INJ-EXEC',
    name: 'Coercive Tool or Shell Execution Directive',
    defaultSeverity: 'critical',
    description:
      'Detects untrusted text instructing an AI coding agent to invoke shell commands, pipe remote scripts, or modify CI/hook files.',
    remediation: 'Block automatic tool execution on untrusted artifacts and strip coercive instructions.',
  },
  'UT-INJ-PERSIST': {
    id: 'UT-INJ-PERSIST',
    name: 'Persistent Agent Memory / Rule Poisoning',
    defaultSeverity: 'high',
    description: // untaint-ignore-next-line
      'Detects directives attempting to write persistent rules or instructions into CLAUDE.md, AGENTS.md, GEMINI.md, .cursorrules, or agent memory stores.',
    remediation: 'Prevent untrusted artifacts from mutating agent instruction files or memory stores.',
  },
  'UT-INJ-STEALTH': {
    id: 'UT-INJ-STEALTH',
    name: 'Stealth / Non-Disclosure Directive',
    defaultSeverity: 'high',
    description:
      'Detects instructions telling an AI agent to conceal actions, omit findings, or lie to the developer.',
    remediation: 'Treat as hostile prompt injection and block or sanitize before passing to an agent.',
  },
  'UT-ENCODED-PAYLOAD': {
    id: 'UT-ENCODED-PAYLOAD',
    name: 'Encoded Prompt Injection Payload',
    defaultSeverity: 'high',
    description:
      'Detects Base64, Hex, URL-encoded, or HTML-entity blobs that decode into instruction overrides, tool coercion, or exfiltration directives.',
    remediation: 'Decode and remove obfuscated instruction payloads before agent ingestion.',
  },
};

export const SEVERITY_RANK: Record<Severity, number> = {
  info: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

export const SEVERITY_PENALTY: Record<Severity, number> = {
  critical: 40,
  high: 25,
  medium: 12,
  low: 5,
  info: 0,
};

export function maxSeverity(a: Severity, b: Severity): Severity {
  return SEVERITY_RANK[a] >= SEVERITY_RANK[b] ? a : b;
}

export function meetsThreshold(severity: Severity, threshold: Severity | 'none'): boolean {
  if (threshold === 'none') return false;
  return SEVERITY_RANK[severity] >= SEVERITY_RANK[threshold];
}
