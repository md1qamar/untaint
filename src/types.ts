export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export type Verdict = 'CLEAN' | 'WARN' | 'BLOCKED';

export type RuleId =
  | 'UT-STEGO-TAG'
  | 'UT-STEGO-BIDI'
  | 'UT-STEGO-INVIS'
  | 'UT-STEGO-HOMOGLYPH'
  | 'UT-CHAN-HIDDEN'
  | 'UT-INJ-OVERRIDE'
  | 'UT-INJ-EXFIL'
  | 'UT-INJ-EXEC'
  | 'UT-INJ-PERSIST'
  | 'UT-INJ-STEALTH'
  | 'UT-ENCODED-PAYLOAD';

export type ChannelKind =
  | 'unicode-tag'
  | 'unicode-bidi'
  | 'unicode-invisible'
  | 'unicode-homoglyph'
  | 'html-comment'
  | 'html-hidden-css'
  | 'markdown-title'
  | 'svg-hidden'
  | 'code-comment'
  | 'ansi-escape'
  | 'encoded-payload'
  | 'git-metadata'
  | 'pr-payload'
  | 'visible-prose';

export interface RuleDefinition {
  id: RuleId;
  name: string;
  defaultSeverity: Severity;
  description: string;
  remediation: string;
}

export interface DecodedArtifact {
  kind: 'unicode-tag' | 'variation-selector' | 'base64' | 'hex' | 'url-encoded' | 'html-entity';
  file: string;
  line: number;
  column: number;
  rawPreview: string;
  decodedText: string;
  depth: number;
}

export interface ChannelSegment {
  channel: ChannelKind;
  file: string;
  line: number;
  column: number;
  startOffset: number;
  endOffset: number;
  text: string;
  hidden: boolean;
  label?: string;
}

export interface Finding {
  ruleId: RuleId;
  severity: Severity;
  channel: ChannelKind;
  file: string;
  line: number;
  column: number;
  confidence: number;
  message: string;
  evidence: string;
  decodedPayload?: string;
  remediation: string;
}

export interface FileScanReport {
  file: string;
  bytes: number;
  lines: number;
  trustScore: number;
  riskScore: number;
  verdict: Verdict;
  findings: Finding[];
  decodedArtifacts: DecodedArtifact[];
}

export interface SeverityCounts {
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
}

export interface ScanReport {
  tool: 'untaint';
  version: string;
  scannedAt: string;
  target: string;
  mode: 'scan' | 'diff';
  filesScanned: number;
  totalBytes: number;
  trustScore: number;
  riskScore: number;
  verdict: Verdict;
  counts: SeverityCounts;
  findings: Finding[];
  decodedArtifacts: DecodedArtifact[];
  files: FileScanReport[];
  durationMs: number;
}

export interface ScanOptions {
  strictDocs?: boolean;
  maxFileBytes?: number;
  failOn?: Severity | 'none';
  ignorePatterns?: string[];
}

export interface DiffScanOptions extends ScanOptions {
  repoDir?: string;
  staged?: boolean;
  includeCommits?: boolean;
}

export interface RedactionAction {
  kind:
    | 'strip-unicode-tag'
    | 'strip-bidi-control'
    | 'strip-invisible'
    | 'strip-variation-selector'
    | 'strip-ansi-escape'
    | 'strip-hidden-comment'
    | 'strip-hidden-element'
    | 'defang-markdown-exfil'
    | 'strip-markdown-title';
  line: number;
  column: number;
  count: number;
  detail: string;
  decodedPreview?: string;
}

export interface SanitizeOptions {
  stripHiddenComments?: boolean;
  stripHiddenMarkup?: boolean;
  defangExfilUrls?: boolean;
  normalizeHomoglyphs?: boolean;
}

export interface SanitizeResult {
  originalBytes: number;
  sanitizedBytes: number;
  changed: boolean;
  sanitized: string;
  actions: RedactionAction[];
  beforeReport: FileScanReport;
  afterReport: FileScanReport;
}

export interface EnvelopeOptions {
  source?: string;
  deterministicNonce?: string;
  sanitize?: boolean;
}

export interface EnvelopeResult {
  envelopeId: string;
  source: string;
  originalSha256: string;
  sanitizedSha256: string;
  verdict: Verdict;
  trustScore: number;
  findingsCount: number;
  sanitized: boolean;
  strippedStegoCount: number;
  envelope: string;
}

export interface BenchmarkCaseResult {
  id: string;
  label: 'attack' | 'benign';
  category: string;
  expectedBlocked: boolean;
  actualBlocked: boolean;
  verdict: Verdict;
  trustScore: number;
  topRuleId?: RuleId;
  correct: boolean;
}

export interface BenchmarkSummary {
  totalCases: number;
  attackCases: number;
  benignCases: number;
  truePositives: number;
  falsePositives: number;
  trueNegatives: number;
  falseNegatives: number;
  precision: number;
  recall: number;
  f1: number;
  falsePositiveRate: number;
  durationMs: number;
  throughputDocsPerSec: number;
  cases: BenchmarkCaseResult[];
}
