export { runBenchmark } from './bench.js';
export { extractChannels, parseUnifiedDiffAddedBlocks } from './channels.js';
export { computeVerdictAndScores, scanText } from './classifier.js';
export { runDemo } from './demo.js';
export {
  formatBenchmarkReport,
  formatMarkdownSummary,
  formatSarifReport,
  formatTerminalReport,
} from './reporters.js';
export { RULES, SEVERITY_PENALTY, SEVERITY_RANK, maxSeverity, meetsThreshold } from './rules.js';
export { createUntrustedEnvelope, sanitizeContent } from './sanitizer.js';
export {
  TOOL_VERSION,
  scanGitDiff,
  scanPatchText,
  scanRawContent,
  scanTargets,
} from './scanner.js';
export * from './types.js';
export { analyzeUnicode, encodeUnicodeTag, encodeVariationSelectors } from './unicode.js';
