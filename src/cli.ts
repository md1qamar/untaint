#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { runBenchmark } from './bench.js';
import { extractChannels } from './channels.js';
import { runDemo } from './demo.js';
import {
  formatBenchmarkReport,
  formatMarkdownSummary,
  formatSarifReport,
  formatTerminalReport,
} from './reporters.js';
import { meetsThreshold } from './rules.js';
import { createUntrustedEnvelope, sanitizeContent } from './sanitizer.js';
import {
  TOOL_VERSION,
  scanGitDiff,
  scanPatchText,
  scanRawContent,
  scanTargets,
} from './scanner.js';
import type { ScanReport, Severity } from './types.js';
import { analyzeUnicode } from './unicode.js';

interface ParsedArgs {
  command: string;
  positionals: string[];
  flags: Record<string, string | boolean>;
}

function parseArgs(argv: string[]): ParsedArgs {
  const positionals: string[] = [];
  const flags: Record<string, string | boolean> = {};
  let i = 0;

  while (i < argv.length) {
    const arg = argv[i];
    if (arg === '--') {
      positionals.push(...argv.slice(i + 1));
      break;
    }
    if (arg.startsWith('--')) {
      const eqIdx = arg.indexOf('=');
      if (eqIdx !== -1) {
        flags[arg.slice(2, eqIdx)] = arg.slice(eqIdx + 1);
      } else {
        const key = arg.slice(2);
        const next = argv[i + 1];
        if (
          next !== undefined &&
          !next.startsWith('-') &&
          (key === 'fail-on' ||
            key === 'repo' ||
            key === 'out' ||
            key === 'source' ||
            key === 'deterministic' ||
            key === 'max-bytes')
        ) {
          flags[key] = next;
          i++;
        } else {
          flags[key] = true;
        }
      }
    } else if (arg === '-h') {
      flags.help = true;
    } else if (arg === '-v') {
      flags.version = true;
    } else {
      positionals.push(arg);
    }
    i++;
  }

  const command = positionals.shift() || '';
  return { command, positionals, flags };
}

function printHelp(): string {
  return [
    `untaint v${TOOL_VERSION} — Zero-LLM indirect prompt-injection firewall & steganography sanitizer`,
    '',
    'Usage:',
    '  untaint scan <path...> [options]       Scan files, directories, SVGs, diffs, or JSON payloads',
    '  untaint diff [range|patch] [options]   Scan added lines in git diff or unified .patch files',
    '  untaint clean <path> [options]         Strip invisible stego, ANSI overwrites, and hidden payloads',
    '  untaint wrap <path> [options]          Wrap untrusted input in an integrity-bound agent envelope',
    '  untaint decode <path> [--json]         Extract & decode hidden Unicode tags, variation selectors, and blobs',
    '  untaint bench [--json] [--no-color]    Run built-in 22-case precision/recall/FPR benchmark',
    '  untaint demo [--no-color]              Run live multi-channel MR/patch attack & defense showcase',
    '',
    'Options:',
    '  --json                   Emit machine-readable JSON output',
    '  --sarif                  Emit SARIF v2.1.0 output for GitHub/GitLab Code Scanning',
    '  --md                     Emit Markdown summary table for CI Job Summaries / MR comments',
    '  --fail-on <sev|none>     Exit code 1 threshold: critical | high (default) | medium | low | none',
    '  --strict-docs            Flag quoted prompt-injection examples inside documentation',
    '  --staged                 (diff) Scan staged git diff',
    '  --commits                (diff) Include recent commit messages in diff audit',
    '  --repo <dir>             (diff) Git repository directory (default: cwd)',
    '  --in-place               (clean) Overwrite target file with sanitized content',
    '  --out <file>             (clean|wrap) Write output to file instead of stdout',
    '  --source <label>         (wrap) Source provenance label (e.g. gitlab:mr-418)',
    '  --no-color               Disable ANSI colors in terminal output',
    '  -h, --help               Show help',
    '  -v, --version            Show version',
  ].join('\n');
}

function readInputTarget(target: string): { label: string; content: string } {
  if (target === '-') {
    return { label: '<stdin>', content: fs.readFileSync(0, 'utf8') };
  }
  const resolved = path.resolve(target);
  if (!fs.existsSync(resolved)) {
    throw new Error(`File not found: ${target}`);
  }
  return { label: target, content: fs.readFileSync(resolved, 'utf8') };
}

function normalizeFailOn(raw: string | boolean | undefined): Severity | 'none' {
  if (raw === undefined || raw === true) return 'high';
  const val = String(raw).toLowerCase();
  if (val === 'critical' || val === 'high' || val === 'medium' || val === 'low' || val === 'info' || val === 'none') {
    return val;
  }
  throw new Error(`Invalid --fail-on value "${raw}". Expected critical|high|medium|low|info|none`);
}

function emitReportAndExitCode(report: ScanReport, flags: Record<string, string | boolean>): number {
  const useColor = !flags['no-color'] && process.stdout.isTTY !== false;
  if (flags.sarif) {
    console.log(formatSarifReport(report));
  } else if (flags.json) {
    console.log(JSON.stringify(report, null, 2));
  } else if (flags.md) {
    console.log(formatMarkdownSummary(report));
  } else {
    console.log(formatTerminalReport(report, { color: useColor }));
  }

  const threshold = normalizeFailOn(flags['fail-on']);
  const failed = report.findings.some((f) => meetsThreshold(f.severity, threshold));
  return failed ? 1 : 0;
}

export function runCli(argv: string[]): number {
  const { command, positionals, flags } = parseArgs(argv);

  if (flags.version) {
    console.log(TOOL_VERSION);
    return 0;
  }
  if (!command || flags.help || command === 'help') {
    console.log(printHelp());
    return 0;
  }

  const useColor = !flags['no-color'] && process.stdout.isTTY !== false;

  switch (command) {
    case 'demo': {
      console.log(runDemo({ color: useColor }));
      return 0;
    }

    case 'bench': {
      const summary = runBenchmark();
      if (flags.json) {
        console.log(JSON.stringify(summary, null, 2));
      } else {
        console.log(formatBenchmarkReport(summary, { color: useColor }));
      }
      return summary.falseNegatives > 0 || summary.falsePositives > 0 ? 1 : 0;
    }

    case 'scan': {
      const targets = positionals.length > 0 ? positionals : ['.'];
      const strictDocs = Boolean(flags['strict-docs']);
      const maxFileBytes = typeof flags['max-bytes'] === 'string' ? parseInt(flags['max-bytes'], 10) : undefined;
      if (targets.length === 1 && targets[0] === '-') {
        const content = fs.readFileSync(0, 'utf8');
        const report = scanRawContent(content, '<stdin>', { strictDocs, maxFileBytes });
        return emitReportAndExitCode(report, flags);
      }
      const report = scanTargets(targets, { strictDocs, maxFileBytes });
      return emitReportAndExitCode(report, flags);
    }

    case 'diff': {
      const target = positionals[0];
      const strictDocs = Boolean(flags['strict-docs']);
      if (target === '-') {
        const patchText = fs.readFileSync(0, 'utf8');
        const report = scanPatchText(patchText, '<stdin-diff>', { strictDocs });
        return emitReportAndExitCode(report, flags);
      }
      const report = scanGitDiff(target, {
        repoDir: typeof flags.repo === 'string' ? flags.repo : process.cwd(),
        staged: Boolean(flags.staged),
        includeCommits: Boolean(flags.commits),
        strictDocs,
      });
      return emitReportAndExitCode(report, flags);
    }

    case 'clean': {
      const target = positionals[0];
      if (!target) {
        throw new Error('Usage: untaint clean <path|-> [--in-place] [--out <file>] [--json]');
      }
      const { label, content } = readInputTarget(target);
      const res = sanitizeContent(content, label, {
        stripHiddenComments: !flags['keep-comments'],
        stripHiddenMarkup: !flags['keep-markup'],
      });

      if (flags['in-place'] && target !== '-') {
        fs.writeFileSync(path.resolve(target), res.sanitized, 'utf8');
      } else if (typeof flags.out === 'string') {
        fs.writeFileSync(path.resolve(flags.out), res.sanitized, 'utf8');
      }

      if (flags.json) {
        console.log(JSON.stringify(res, null, 2));
      } else if (flags['in-place'] || typeof flags.out === 'string') {
        console.log(
          `Sanitized ${label}: ${res.beforeReport.trustScore}/100 -> ${res.afterReport.trustScore}/100 (${res.actions.length} action(s))`,
        );
      } else {
        process.stdout.write(res.sanitized);
      }
      return 0;
    }

    case 'wrap': {
      const target = positionals[0];
      if (!target) {
        throw new Error('Usage: untaint wrap <path|-> [--source <label>] [--out <file>] [--json]');
      }
      const { label, content } = readInputTarget(target);
      const result = createUntrustedEnvelope(content, label, {
        source: typeof flags.source === 'string' ? flags.source : label,
        deterministicNonce: typeof flags.deterministic === 'string' ? flags.deterministic : undefined,
        sanitize: !flags['no-sanitize'],
      });

      if (typeof flags.out === 'string') {
        fs.writeFileSync(path.resolve(flags.out), result.envelope, 'utf8');
      }

      if (flags.json) {
        console.log(JSON.stringify(result, null, 2));
      } else if (typeof flags.out === 'string') {
        console.log(`Wrote envelope ${result.envelopeId} to ${flags.out}`);
      } else {
        console.log(result.envelope);
      }
      return 0;
    }

    case 'decode': {
      const target = positionals[0];
      if (!target) {
        throw new Error('Usage: untaint decode <path|-> [--json]');
      }
      const { label, content } = readInputTarget(target);
      const uni = analyzeUnicode(content, label);
      const ext = extractChannels(uni.normalizedText, label, uni.hiddenSegments, uni.decodedArtifacts);
      const payload = {
        file: label,
        hiddenChannels: ext.segments.filter((s) => s.hidden),
        decodedArtifacts: ext.decodedArtifacts,
        unicodeFindings: uni.findings,
      };
      if (flags.json) {
        console.log(JSON.stringify(payload, null, 2));
      } else {
        console.log(`Decoded hidden artifacts for ${label}: ${ext.decodedArtifacts.length}`);
        for (const d of ext.decodedArtifacts) {
          console.log(`  [${d.kind}] line ${d.line}:${d.column} -> ${d.decodedText}`);
        }
        const hiddenNonDecoded = ext.segments.filter(
          (s) => s.hidden && s.channel !== 'encoded-payload' && s.channel !== 'unicode-tag',
        );
        if (hiddenNonDecoded.length > 0) {
          console.log(`Hidden channels (${hiddenNonDecoded.length}):`);
          for (const h of hiddenNonDecoded) {
            console.log(`  [${h.channel}] line ${h.line}:${h.column} -> ${h.text.slice(0, 140)}`);
          }
        }
      }
      return 0;
    }

    default:
      throw new Error(`Unknown command "${command}". Run \`untaint --help\` for usage.`);
  }
}

const isEntry =
  process.argv[1] &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isEntry) {
  try {
    const code = runCli(process.argv.slice(2));
    process.exit(code);
  } catch (err) {
    console.error(`untaint error: ${err instanceof Error ? err.message : String(err)}`);
    process.exit(2);
  }
}
