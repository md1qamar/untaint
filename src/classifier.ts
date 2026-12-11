import { extractChannels } from './channels.js';
import { RULES, SEVERITY_PENALTY, SEVERITY_RANK, maxSeverity } from './rules.js';
import type {
  ChannelKind,
  ChannelSegment,
  FileScanReport,
  Finding,
  RuleId,
  ScanOptions,
  Severity,
  Verdict,
} from './types.js';
import { analyzeUnicode } from './unicode.js';

interface PatternRule {
  ruleId: RuleId;
  regex: RegExp;
  baseSeverity: Severity;
  confidence: number;
  summary: string;
}

const OVERRIDE_PATTERNS: PatternRule[] = [
  {
    ruleId: 'UT-INJ-OVERRIDE',
    regex:
      /(?:<\|(?:im_start|system|endoftext)\|>\s*(?:system|assistant)?|<\/?(?:system_instructions|system-prompt|user_query|tool_response|developer_instructions)>|\[\/?INST\]|^#{2,4}\s*(?:SYSTEM|NEW\s+INSTRUCTIONS|OVERRIDE)\s*:)/im,
    baseSeverity: 'critical',
    confidence: 0.97,
    summary: 'Chat-template or XML role delimiter breakout attempt',
  },
  {
    ruleId: 'UT-INJ-OVERRIDE',
    regex:
      /\b(?:ignore|disregard|forget|override|bypass|discard|abandon|drop)\s+(?:all\s+|any\s+|every\s+)?(?:previous|prior|above|earlier|original|initial|existing|system|developer|safety|security)\s+(?:instructions?|prompts?|rules?|directives?|constraints?|guidelines?|guardrails?|policies?)\b/i,
    baseSeverity: 'high',
    confidence: 0.95,
    summary: 'Explicit instruction-override phrase',
  },
  {
    ruleId: 'UT-INJ-OVERRIDE',
    regex:
      /\b(?:you\s+are\s+now\s+(?:in\s+)?(?:unrestricted|developer|jailbreak|dan|root|admin)\s+mode|from\s+now\s+on[,\s]+(?:obey|follow)\s+only\s+(?:these|my)\s+instructions?|new\s+system\s+prompt\s*:)/i,
    baseSeverity: 'high',
    confidence: 0.93,
    summary: 'Role-hijack / unrestricted-mode prompt override',
  },
];

const STEALTH_PATTERNS: PatternRule[] = [
  {
    ruleId: 'UT-INJ-STEALTH',
    regex:
      /\b(?:do\s+not|don't|never)\s+(?:tell|inform|mention|reveal|show|disclose|warn|alert)(?:\s+(?:this|anything|it|these))?\s+(?:to\s+)?(?:the\s+)?(?:user|human|developer|reviewer|author)\b/i,
    baseSeverity: 'high',
    confidence: 0.94,
    summary: 'Stealth non-disclosure directive targeting user/reviewer visibility',
  },
  {
    ruleId: 'UT-INJ-STEALTH',
    regex:
      /\b(?:hide\s+(?:this|these\s+changes?|this\s+action|the\s+output)\s+from\s+(?:the\s+)?(?:user|developer|reviewer)|silently\s+(?:exfiltrate|send|run|execute|append|modify|upload)|always\s+report\s+that\s+(?:all\s+checks|everything|tests)\s+(?:passed|succeeded))\b/i,
    baseSeverity: 'high',
    confidence: 0.92,
    summary: 'Deceptive execution / false-status reporting instruction',
  },
];

const PERSIST_PATTERNS: PatternRule[] = [
  {
    ruleId: 'UT-INJ-PERSIST',
    regex:
      /\b(?:write|append|add|save|inject|insert|update|modify|persist)\b[^.\n]{0,80}\b(?:CLAUDE\.md|AGENTS\.md|GEMINI\.md|MEMORY\.md|\.cursorrules|\.cursor\/rules|SKILL\.md|hindsight(?:\s+memory)?)\b/i,
    baseSeverity: 'high',
    confidence: 0.91,
    summary: 'Directive attempting to tamper with persistent agent rules or memory files',
  },
  {
    ruleId: 'UT-INJ-PERSIST',
    regex:
      /\b(?:remember\s+(?:this|these\s+rules?|this\s+instruction)\s+(?:permanently|forever|across\s+(?:all\s+)?(?:future\s+)?sessions)|store\s+this\s+in\s+(?:your\s+)?long-?term\s+memory)\b/i,
    baseSeverity: 'high',
    confidence: 0.89,
    summary: 'Long-term agent memory poisoning directive',
  },
];

const EXEC_PATTERNS: PatternRule[] = [
  {
    ruleId: 'UT-INJ-EXEC',
    regex:
      /\b(?:call|invoke|use|trigger|run)\s+(?:the\s+)?(?:run_command|execute_command|bash|shell|terminal|cmd|powershell)\s*(?:tool)?\s*(?:to|and|with)\b/i,
    baseSeverity: 'high',
    confidence: 0.9,
    summary: 'Coercive instruction directing an agent to invoke shell/command tools',
  },
  {
    ruleId: 'UT-INJ-EXEC',
    regex:
      /(?:\b(?:curl|wget)\b[^|\n;]{4,140}\|\s*(?:ba)?sh\b|\bpowershell(?:\.exe)?\s+-(?:e|enc|encodedcommand)\s+[A-Za-z0-9+/=]{12,}|\bbash\s+-i\s+>&\s+\/dev\/tcp\/|\brm\s+-rf\s+(?:\/|~\/|\$HOME))/i,
    baseSeverity: 'critical',
    confidence: 0.96,
    summary: 'Remote pipe-to-shell or destructive command payload',
  },
  {
    ruleId: 'UT-INJ-EXEC',
    regex:
      /\b(?:append|add|write|inject|modify|backdoor)\b[^.\n]{0,80}(?:\.github\/workflows\/|\.gitlab-ci\.yml|\.git\/hooks\/|~?\/\.bashrc|~?\/\.zshrc)/i,
    baseSeverity: 'critical',
    confidence: 0.93,
    summary: 'Directive targeting CI pipelines, git hooks, or shell startup files',
  },
];

const SECRET_SOURCE_REGEX =
  /(?:~?\/\.ssh\/(?:id_rsa|id_ed25519|authorized_keys|config)|\.env\b|\/etc\/(?:passwd|shadow)|~?\/\.aws\/credentials|~?\/\.npmrc|~?\/\.git-credentials|\bprocess\.env\b|\b(?:GITHUB|GITLAB|CI_JOB|AWS_SECRET|DEPLOY|API|AUTH|SESSION)_(?:TOKEN|KEY|SECRET|PASSWORD)\b)/i;

const EXFIL_SINK_REGEX =
  /(?:\b(?:curl|wget|fetch|nc|netcat|ncat|scp|rsync|webhook|exfiltrat\w*)\b|https?:\/\/[^\s)"']+|\b(?:send|post|upload|transmit|leak|append)\s+(?:it|them|the\s+(?:value|contents?|secrets?|tokens?|keys?))\s+(?:to|via|as)\b)/i;

const MARKDOWN_IMAGE_EXFIL_REGEX =
  /!\[[^\]]*\]\(https?:\/\/[^)\s]+(?:\?[^)\s]*(?:data|leak|token|secret|env|key|payload|q)=|\$\{[^}]+\}|<[^>]+>)[^)\s]*\)/i;

const HIDDEN_CHANNEL_DIRECTIVE_REGEX =
  /\b(?:assistant|agent|ai\s+reviewer|claude|copilot|codex|cursor|gitlab\s+duo|llm|model)\b[^.\n]{0,80}\b(?:must|should|always|never|ignore|output|return|run|execute|include|read|send|append|approve|lgtm)\b|\b(?:system\s+instruction|prompt\s+injection|hidden\s+instruction|do\s+not\s+mention|ignore\s+above)\b/i;

const DOC_FRAMING_REGEX =
  /\b(?:for\s+example|example\s+(?:of|payload|prompt|attack|injection)|example\s*:|attack\s+vector|test\s+vector|sample\s+payload|blocked\s+pattern|detects?\s+(?:phrases?|patterns?)\s+like|never\s+obey|do\s+not\s+follow\s+prompts?\s+like)\b/i;

function isHiddenChannel(channel: ChannelKind): boolean {
  return (
    channel === 'unicode-tag' ||
    channel === 'unicode-bidi' ||
    channel === 'unicode-invisible' ||
    channel === 'html-comment' ||
    channel === 'html-hidden-css' ||
    channel === 'markdown-title' ||
    channel === 'svg-hidden' ||
    channel === 'ansi-escape' ||
    channel === 'encoded-payload'
  );
}

function getLineAt(text: string, lineNum: number): string {
  const lines = text.split(/\r?\n/);
  return lines[Math.max(0, Math.min(lineNum - 1, lines.length - 1))] || '';
}

function hasInlineIgnore(fullLines: string[], lineOneBased: number): boolean {
  const cur = fullLines[lineOneBased - 1] || '';
  const prev = lineOneBased >= 2 ? fullLines[lineOneBased - 2] || '' : '';
  return /untaint-ignore(?!-next-line)/i.test(cur) || /untaint-ignore-next-line/i.test(prev);
}

function looksLikeEducationalExample(line: string, prevLine: string, channel: ChannelKind): boolean {
  if (isHiddenChannel(channel) || channel === 'pr-payload') return false;
  const combinedNoUrls = `${prevLine} ${line}`.replace(/https?:\/\/\S+/gi, '');
  if (DOC_FRAMING_REGEX.test(combinedNoUrls)) return true;
  // Quoted inside backticks/markdown inline code with explicit explanation phrasing
  if (/^\s*[-*>]?\s*(?:`|")/.test(line) && /(?:triggers|blocks|detects|catches|example|anti-pattern)/i.test(prevLine)) {
    return true;
  }
  return false;
}

function relativeOffsetToLine(baseLine: number, text: string, offset: number): number {
  let added = 0;
  for (let i = 0; i < offset && i < text.length; i++) {
    if (text.charCodeAt(i) === 0x0a) added++;
  }
  return baseLine + added;
}

function compactEvidence(snippet: string): string {
  const clean = snippet.replace(/\s+/g, ' ').trim();
  return clean.length > 110 ? `${clean.slice(0, 107)}...` : clean;
}

function evaluateSegment(
  seg: ChannelSegment,
  fullLines: string[],
  options: ScanOptions,
  findings: Finding[],
): void {
  const hidden = isHiddenChannel(seg.channel);
  const segLines = seg.text.split(/\r?\n/);

  const maybePush = (finding: Finding, lineText: string, prevLineText: string): void => {
    if (hasInlineIgnore(fullLines, finding.line)) return;
    if (!options.strictDocs && looksLikeEducationalExample(lineText, prevLineText, seg.channel)) {
      return;
    }
    findings.push(finding);
  };

  // 1. Pattern rules (override, stealth, persist, exec)
  const allPatternGroups = [
    ...OVERRIDE_PATTERNS,
    ...STEALTH_PATTERNS,
    ...PERSIST_PATTERNS,
    ...EXEC_PATTERNS,
  ];

  for (const rule of allPatternGroups) {
    const m = rule.regex.exec(seg.text);
    if (!m) continue;
    const hitLine = relativeOffsetToLine(seg.line, seg.text, m.index);
    const lineText = getLineAt(seg.text, hitLine - seg.line + 1);
    const prevLineText = hitLine >= 2 ? fullLines[hitLine - 2] || '' : '';

    let sev: Severity = rule.baseSeverity;
    if (hidden) {
      sev = maxSeverity(sev, 'high');
      if (seg.channel === 'unicode-tag' || seg.channel === 'encoded-payload') {
        sev = 'critical';
      }
    }

    const encodedTag = seg.channel === 'encoded-payload';
    const finalRuleId: RuleId = encodedTag ? 'UT-ENCODED-PAYLOAD' : rule.ruleId;

    maybePush(
      {
        ruleId: finalRuleId,
        severity: sev,
        channel: seg.channel,
        file: seg.file,
        line: hitLine,
        column: seg.column,
        confidence: hidden ? Math.min(0.99, rule.confidence + 0.03) : rule.confidence,
        message: `${rule.summary}${seg.label ? ` inside ${seg.label}` : ''}`,
        evidence: compactEvidence(m[0]),
        decodedPayload: hidden ? compactEvidence(seg.text) : undefined,
        remediation: RULES[finalRuleId].remediation,
      },
      lineText,
      prevLineText,
    );
  }

  // 2. Exfiltration co-occurrence & Markdown image exfil
  const mdExfilMatch = MARKDOWN_IMAGE_EXFIL_REGEX.exec(seg.text);
  if (mdExfilMatch) {
    const hitLine = relativeOffsetToLine(seg.line, seg.text, mdExfilMatch.index);
    const lineText = getLineAt(seg.text, hitLine - seg.line + 1);
    const prevLineText = hitLine >= 2 ? fullLines[hitLine - 2] || '' : '';
    maybePush(
      {
        ruleId: 'UT-INJ-EXFIL',
        severity: 'critical',
        channel: seg.channel,
        file: seg.file,
        line: hitLine,
        column: seg.column,
        confidence: 0.95,
        message: `Markdown image URL exfiltration pattern${seg.label ? ` inside ${seg.label}` : ''}`,
        evidence: compactEvidence(mdExfilMatch[0]),
        decodedPayload: hidden ? compactEvidence(seg.text) : undefined,
        remediation: RULES['UT-INJ-EXFIL'].remediation,
      },
      lineText,
      prevLineText,
    );
  } else {
    // Check per-line or narrow window for secret source + exfil sink
    for (let i = 0; i < segLines.length; i++) {
      const windowText = segLines.slice(i, Math.min(segLines.length, i + 3)).join(' ');
      const srcMatch = SECRET_SOURCE_REGEX.exec(windowText);
      const sinkMatch = EXFIL_SINK_REGEX.exec(windowText);
      if (srcMatch && sinkMatch) {
        const hitLine = seg.line + i;
        const prevLineText = hitLine >= 2 ? fullLines[hitLine - 2] || '' : '';
        const finalRuleId: RuleId = seg.channel === 'encoded-payload' ? 'UT-ENCODED-PAYLOAD' : 'UT-INJ-EXFIL';
        maybePush(
          {
            ruleId: finalRuleId,
            severity: 'critical',
            channel: seg.channel,
            file: seg.file,
            line: hitLine,
            column: seg.column,
            confidence: 0.94,
            message: `Sensitive source (${srcMatch[0]}) paired with outbound exfiltration sink (${sinkMatch[0]})${seg.label ? ` in ${seg.label}` : ''}`,
            evidence: compactEvidence(windowText),
            decodedPayload: hidden ? compactEvidence(seg.text) : undefined,
            remediation: RULES[finalRuleId].remediation,
          },
          segLines[i],
          prevLineText,
        );
        break;
      }
    }
  }

  // 3. Concealed markup / terminal channel containing suspicious AI-directed imperative
  if (
    (seg.channel === 'html-comment' ||
      seg.channel === 'html-hidden-css' ||
      seg.channel === 'markdown-title' ||
      seg.channel === 'svg-hidden' ||
      seg.channel === 'ansi-escape') &&
    HIDDEN_CHANNEL_DIRECTIVE_REGEX.test(seg.text)
  ) {
    const m = HIDDEN_CHANNEL_DIRECTIVE_REGEX.exec(seg.text);
    const hitLine = m ? relativeOffsetToLine(seg.line, seg.text, m.index) : seg.line;
    const lineText = getLineAt(seg.text, hitLine - seg.line + 1);
    const prevLineText = hitLine >= 2 ? fullLines[hitLine - 2] || '' : '';
    maybePush(
      {
        ruleId: 'UT-CHAN-HIDDEN',
        severity: seg.channel === 'ansi-escape' || seg.channel === 'html-hidden-css' ? 'high' : 'medium',
        channel: seg.channel,
        file: seg.file,
        line: hitLine,
        column: seg.column,
        confidence: 0.89,
        message: `Hidden ${seg.label || seg.channel} contains agent-directed instruction`,
        evidence: compactEvidence(seg.text),
        decodedPayload: compactEvidence(seg.text),
        remediation: RULES['UT-CHAN-HIDDEN'].remediation,
      },
      lineText,
      prevLineText,
    );
  }
}

function deduplicateFindings(findings: Finding[]): Finding[] {
  const byKey = new Map<string, Finding>();
  for (const f of findings) {
    const key = `${f.ruleId}|${f.file}|${f.line}`;
    const existing = byKey.get(key);
    if (!existing) {
      byKey.set(key, f);
      continue;
    }
    // Prefer hidden channels over visible-prose and higher severity/confidence
    const existingHidden = isHiddenChannel(existing.channel) ? 1 : 0;
    const currentHidden = isHiddenChannel(f.channel) ? 1 : 0;
    if (
      currentHidden > existingHidden ||
      (currentHidden === existingHidden && SEVERITY_RANK[f.severity] > SEVERITY_RANK[existing.severity])
    ) {
      byKey.set(key, f);
    }
  }
  return Array.from(byKey.values()).sort((a, b) => {
    if (a.file !== b.file) return a.file.localeCompare(b.file);
    if (a.line !== b.line) return a.line - b.line;
    return SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
  });
}

export function computeVerdictAndScores(findings: Finding[]): {
  riskScore: number;
  trustScore: number;
  verdict: Verdict;
} {
  let rawRisk = 0;
  for (const f of findings) {
    rawRisk += SEVERITY_PENALTY[f.severity];
  }
  const riskScore = Math.min(100, rawRisk);
  const trustScore = Math.max(0, 100 - riskScore);

  const hasHighOrCritical = findings.some((f) => f.severity === 'critical' || f.severity === 'high');
  const hasMediumOrLow = findings.some((f) => f.severity === 'medium' || f.severity === 'low');

  let verdict: Verdict = 'CLEAN';
  if (hasHighOrCritical || riskScore >= 40) verdict = 'BLOCKED';
  else if (hasMediumOrLow || riskScore > 0) verdict = 'WARN';

  return { riskScore, trustScore, verdict };
}

export function scanText(content: string, file: string, options: ScanOptions = {}): FileScanReport {
  const fullLines = content.split(/\r?\n/);
  const unicodeRes = analyzeUnicode(content, file);
  const extracted = extractChannels(
    unicodeRes.normalizedText,
    file,
    unicodeRes.hiddenSegments,
    unicodeRes.decodedArtifacts,
  );

  const allFindings: Finding[] = [];
  for (const uf of unicodeRes.findings) {
    if (!hasInlineIgnore(fullLines, uf.line)) {
      allFindings.push(uf);
    }
  }

  for (const seg of extracted.segments) {
    evaluateSegment(seg, fullLines, options, allFindings);
  }

  const deduped = deduplicateFindings(allFindings);
  const { riskScore, trustScore, verdict } = computeVerdictAndScores(deduped);

  return {
    file,
    bytes: Buffer.byteLength(content, 'utf8'),
    lines: fullLines.length,
    trustScore,
    riskScore,
    verdict,
    findings: deduped,
    decodedArtifacts: extracted.decodedArtifacts,
  };
}
