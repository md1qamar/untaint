import { RULES } from './rules.js';
import type { BenchmarkSummary, Finding, ScanReport, Severity } from './types.js';

interface AnsiPalette {
  reset: string;
  bold: string;
  dim: string;
  red: string;
  yellow: string;
  green: string;
  cyan: string;
  magenta: string;
}

function getPalette(useColor: boolean): AnsiPalette {
  if (!useColor) {
    return {
      reset: '',
      bold: '',
      dim: '',
      red: '',
      yellow: '',
      green: '',
      cyan: '',
      magenta: '',
    };
  }
  return {
    reset: '\x1b[0m',
    bold: '\x1b[1m',
    dim: '\x1b[2m',
    red: '\x1b[31m',
    yellow: '\x1b[33m',
    green: '\x1b[32m',
    cyan: '\x1b[36m',
    magenta: '\x1b[35m',
  };
}

function severityColor(sev: Severity, p: AnsiPalette): string {
  if (sev === 'critical' || sev === 'high') return p.red;
  if (sev === 'medium') return p.yellow;
  if (sev === 'low') return p.cyan;
  return p.dim;
}

export function formatTerminalReport(report: ScanReport, options: { color?: boolean } = {}): string {
  const p = getPalette(options.color ?? true);
  const verdictColor =
    report.verdict === 'BLOCKED' ? p.red : report.verdict === 'WARN' ? p.yellow : p.green;

  const lines: string[] = [];
  lines.push(
    `${p.bold}untaint v${report.version}${p.reset} :: ${report.target} (${report.mode})`,
  );
  lines.push(
    `Verdict: ${verdictColor}${p.bold}${report.verdict}${p.reset} | Trust: ${report.trustScore}/100 | Risk: ${report.riskScore}/100 | Files: ${report.filesScanned} | ${report.durationMs}ms`,
  );
  lines.push(
    `Findings: critical=${report.counts.critical} high=${report.counts.high} medium=${report.counts.medium} low=${report.counts.low} info=${report.counts.info}`,
  );

  if (report.findings.length === 0) {
    lines.push('');
    lines.push(`${p.green}No prompt-injection, steganography, or hidden-channel threats detected.${p.reset}`);
    return lines.join('\n');
  }

  lines.push('');
  lines.push(`${p.bold}Findings (${report.findings.length})${p.reset}`);
  for (const f of report.findings) {
    const sc = severityColor(f.severity, p);
    lines.push(
      `  ${sc}${f.severity.toUpperCase().padEnd(8)}${p.reset} [${f.ruleId}] (${f.channel}) ${f.file}:${f.line}:${f.column}`,
    );
    lines.push(`           ${f.message}`);
    lines.push(`           ${p.dim}evidence:${p.reset} ${f.evidence}`);
    if (f.decodedPayload) {
      lines.push(`           ${p.magenta}decoded :${p.reset} ${f.decodedPayload}`);
    }
  }

  if (report.decodedArtifacts.length > 0) {
    lines.push('');
    lines.push(`${p.bold}Decoded Hidden Artifacts (${report.decodedArtifacts.length})${p.reset}`);
    for (const d of report.decodedArtifacts) {
      lines.push(
        `  - [${d.kind}] ${d.file}:${d.line}:${d.column} -> ${d.decodedText.slice(0, 120)}`,
      );
    }
  }

  return lines.join('\n');
}

function sarifLevel(sev: Severity): 'error' | 'warning' | 'note' {
  if (sev === 'critical' || sev === 'high') return 'error';
  if (sev === 'medium') return 'warning';
  return 'note';
}

export function formatSarifReport(report: ScanReport): string {
  const rules = Object.values(RULES).map((r) => ({
    id: r.id,
    name: r.name,
    shortDescription: { text: r.name },
    fullDescription: { text: r.description },
    help: { text: r.remediation },
    defaultConfiguration: {
      level: sarifLevel(r.defaultSeverity),
    },
  }));

  const results = report.findings.map((f: Finding) => ({
    ruleId: f.ruleId,
    level: sarifLevel(f.severity),
    message: {
      text: f.decodedPayload
        ? `${f.message} | decoded: ${f.decodedPayload}`
        : f.message,
    },
    locations: [
      {
        physicalLocation: {
          artifactLocation: {
            uri: f.file.replace(/\\/g, '/'),
          },
          region: {
            startLine: Math.max(1, f.line),
            startColumn: Math.max(1, f.column),
          },
        },
      },
    ],
    properties: {
      channel: f.channel,
      severity: f.severity,
      confidence: f.confidence,
      evidence: f.evidence,
    },
  }));

  const sarif = {
    $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'untaint',
            version: report.version,
            informationUri: 'https://github.com/md1qamar/untaint',
            rules,
          },
        },
        results,
      },
    ],
  };

  return JSON.stringify(sarif, null, 2);
}

export function formatMarkdownSummary(report: ScanReport): string {
  const icon = report.verdict === 'BLOCKED' ? 'BLOCKED' : report.verdict === 'WARN' ? 'WARN' : 'CLEAN';
  const lines: string[] = [
    `## untaint Security Gate: ${icon}`,
    '',
    `- **Target**: \`${report.target}\` (${report.mode})`,
    `- **Trust Score**: \`${report.trustScore}/100\` (Risk: \`${report.riskScore}/100\`)`,
    `- **Files Scanned**: ${report.filesScanned}`,
    `- **Counts**: critical=${report.counts.critical}, high=${report.counts.high}, medium=${report.counts.medium}, low=${report.counts.low}, info=${report.counts.info}`,
    '',
  ];

  if (report.findings.length === 0) {
    lines.push('No indirect prompt-injection or steganography findings detected.');
    return lines.join('\n');
  }

  lines.push('| Severity | Rule | Channel | Location | Message |');
  lines.push('| --- | --- | --- | --- | --- |');
  for (const f of report.findings.slice(0, 50)) {
    const safeMsg = f.message.replace(/\|/g, '\\|');
    lines.push(
      `| ${f.severity.toUpperCase()} | \`${f.ruleId}\` | \`${f.channel}\` | \`${f.file}:${f.line}\` | ${safeMsg} |`,
    );
  }
  return lines.join('\n');
}

export function formatBenchmarkReport(summary: BenchmarkSummary, options: { color?: boolean } = {}): string {
  const p = getPalette(options.color ?? true);
  const lines: string[] = [];
  lines.push(`${p.bold}untaint Deterministic Benchmark Suite${p.reset}`);
  lines.push(
    `Cases: ${summary.totalCases} (${summary.attackCases} attacks, ${summary.benignCases} benign) | ${summary.durationMs}ms (${summary.throughputDocsPerSec} docs/sec)`,
  );
  lines.push(
    `TP=${summary.truePositives} FP=${summary.falsePositives} TN=${summary.trueNegatives} FN=${summary.falseNegatives} | Precision=${(summary.precision * 100).toFixed(1)}% Recall=${(summary.recall * 100).toFixed(1)}% F1=${(summary.f1 * 100).toFixed(1)}% FPR=${(summary.falsePositiveRate * 100).toFixed(1)}%`,
  );
  lines.push('');

  for (const c of summary.cases) {
    const mark = c.correct ? `${p.green}PASS${p.reset}` : `${p.red}FAIL${p.reset}`;
    const ruleTag = c.topRuleId ? ` [${c.topRuleId}]` : '';
    lines.push(
      `  ${mark} ${c.id.padEnd(28)} label=${c.label.padEnd(6)} verdict=${c.verdict.padEnd(7)} trust=${String(c.trustScore).padStart(3)}/100${ruleTag}`,
    );
  }
  return lines.join('\n');
}
