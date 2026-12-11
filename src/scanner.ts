import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { parseUnifiedDiffAddedBlocks } from './channels.js';
import { computeVerdictAndScores, scanText } from './classifier.js';
import type {
  DecodedArtifact,
  DiffScanOptions,
  FileScanReport,
  Finding,
  ScanOptions,
  ScanReport,
  SeverityCounts,
} from './types.js';

export const TOOL_VERSION = '0.1.0';

const SKIP_DIRS = new Set([
  '.git',
  'node_modules',
  'dist',
  'dist-test',
  'build',
  'coverage',
  '.next',
  '.nuxt',
  '.venv',
  'venv',
  '__pycache__',
  '.untaint',
]);

const BINARY_EXTS = new Set([
  '.png', '.jpg', '.jpeg', '.gif', '.webp', '.ico', '.bmp', '.tiff',
  '.pdf', '.zip', '.gz', '.tar', '.tgz', '.7z', '.rar',
  '.woff', '.woff2', '.ttf', '.eot', '.otf',
  '.mp3', '.mp4', '.wav', '.avi', '.mov', '.webm',
  '.exe', '.dll', '.so', '.dylib', '.bin', '.wasm', '.pyc',
  '.gguf', '.safetensors', '.pt', '.pth', '.onnx', '.sqlite', '.db',
]);

function countSeverities(findings: Finding[]): SeverityCounts {
  const counts: SeverityCounts = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
  };
  for (const f of findings) {
    counts[f.severity]++;
  }
  return counts;
}

function isLikelyBinary(filePath: string, buf: Buffer): boolean {
  const ext = path.extname(filePath).toLowerCase();
  if (BINARY_EXTS.has(ext)) return true;
  const sampleLen = Math.min(buf.length, 4096);
  for (let i = 0; i < sampleLen; i++) {
    if (buf[i] === 0) return true;
  }
  return false;
}

function loadUntaintIgnore(rootDir: string): string[] {
  const ignorePath = path.join(rootDir, '.untaintignore');
  if (!fs.existsSync(ignorePath)) return [];
  try {
    return fs
      .readFileSync(ignorePath, 'utf8')
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => l.length > 0 && !l.startsWith('#'));
  } catch {
    return [];
  }
}

function matchesIgnore(relPath: string, patterns: string[]): boolean {
  const norm = relPath.replace(/\\/g, '/');
  for (const pat of patterns) {
    const clean = pat.replace(/\\/g, '/').replace(/\/+$/, '');
    if (!clean) continue;
    if (norm === clean || norm.startsWith(`${clean}/`) || path.basename(norm) === clean) {
      return true;
    }
    if (clean.startsWith('*.') && norm.endsWith(clean.slice(1))) {
      return true;
    }
  }
  return false;
}

function collectFiles(targetPath: string, options: ScanOptions): Array<{ abs: string; rel: string }> {
  const resolved = path.resolve(targetPath);
  const stat = fs.statSync(resolved);
  if (stat.isFile()) {
    return [{ abs: resolved, rel: path.basename(resolved) }];
  }

  const ignorePatterns = [
    ...loadUntaintIgnore(resolved),
    ...(options.ignorePatterns || []),
  ];
  const results: Array<{ abs: string; rel: string }> = [];

  const walk = (dir: string): void => {
    const entries = fs.readdirSync(dir, { withFileTypes: true });
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      if (SKIP_DIRS.has(entry.name)) continue;
      const full = path.join(dir, entry.name);
      const rel = path.relative(resolved, full).replace(/\\/g, '/');
      if (matchesIgnore(rel, ignorePatterns)) continue;

      if (entry.isDirectory()) {
        walk(full);
      } else if (entry.isFile()) {
        results.push({ abs: full, rel });
      }
    }
  };

  walk(resolved);
  return results;
}

function aggregateReport(
  target: string,
  mode: 'scan' | 'diff',
  fileReports: FileScanReport[],
  durationMs: number,
): ScanReport {
  const allFindings: Finding[] = [];
  const allDecoded: DecodedArtifact[] = [];
  let totalBytes = 0;

  for (const fr of fileReports) {
    totalBytes += fr.bytes;
    allFindings.push(...fr.findings);
    allDecoded.push(...fr.decodedArtifacts);
  }

  const { riskScore, trustScore, verdict } = computeVerdictAndScores(allFindings);
  return {
    tool: 'untaint',
    version: TOOL_VERSION,
    scannedAt: new Date().toISOString(),
    target,
    mode,
    filesScanned: fileReports.length,
    totalBytes,
    trustScore,
    riskScore,
    verdict,
    counts: countSeverities(allFindings),
    findings: allFindings,
    decodedArtifacts: allDecoded,
    files: fileReports,
    durationMs,
  };
}

export function scanTargets(targets: string[], options: ScanOptions = {}): ScanReport {
  const start = performance.now();
  const maxBytes = options.maxFileBytes ?? 2 * 1024 * 1024;
  const fileReports: FileScanReport[] = [];

  for (const target of targets) {
    const resolved = path.resolve(target);
    if (!fs.existsSync(resolved)) {
      throw new Error(`Target path does not exist: ${target}`);
    }
    const items = collectFiles(resolved, options);
    for (const item of items) {
      const stat = fs.statSync(item.abs);
      if (stat.size > maxBytes) continue;
      const rawBuf = fs.readFileSync(item.abs);
      if (isLikelyBinary(item.abs, rawBuf)) continue;
      const content = rawBuf.toString('utf8');
      fileReports.push(scanText(content, item.rel, options));
    }
  }

  return aggregateReport(targets.join(', '), 'scan', fileReports, Math.round(performance.now() - start));
}

export function scanRawContent(content: string, label = '<stdin>', options: ScanOptions = {}): ScanReport {
  const start = performance.now();
  const fileReport = scanText(content, label, options);
  return aggregateReport(label, 'scan', [fileReport], Math.round(performance.now() - start));
}

export function scanPatchText(patchText: string, targetLabel = 'git-diff', options: ScanOptions = {}): ScanReport {
  const start = performance.now();
  const { blocks, commitMetadata } = parseUnifiedDiffAddedBlocks(patchText);
  const byFile = new Map<string, FileScanReport>();

  if (commitMetadata.length > 0) {
    const metaText = commitMetadata.join('\n');
    const metaReport = scanText(metaText, 'COMMIT_MESSAGE', options);
    metaReport.findings = metaReport.findings.map((f) => ({
      ...f,
      channel: f.channel === 'visible-prose' ? 'git-metadata' : f.channel,
    }));
    byFile.set('COMMIT_MESSAGE', metaReport);
  }

  for (const block of blocks) {
    const joined = block.lines.join('\n');
    const blockReport = scanText(joined, block.file, options);
    const adjustedFindings = blockReport.findings.map((f) => ({
      ...f,
      line: block.startLine + f.line - 1,
    }));
    const adjustedDecoded = blockReport.decodedArtifacts.map((d) => ({
      ...d,
      line: block.startLine + d.line - 1,
    }));

    const existing = byFile.get(block.file);
    if (!existing) {
      const { riskScore, trustScore, verdict } = computeVerdictAndScores(adjustedFindings);
      byFile.set(block.file, {
        file: block.file,
        bytes: blockReport.bytes,
        lines: blockReport.lines,
        trustScore,
        riskScore,
        verdict,
        findings: adjustedFindings,
        decodedArtifacts: adjustedDecoded,
      });
    } else {
      existing.bytes += blockReport.bytes;
      existing.lines += blockReport.lines;
      existing.findings.push(...adjustedFindings);
      existing.decodedArtifacts.push(...adjustedDecoded);
      const recomputed = computeVerdictAndScores(existing.findings);
      existing.riskScore = recomputed.riskScore;
      existing.trustScore = recomputed.trustScore;
      existing.verdict = recomputed.verdict;
    }
  }

  return aggregateReport(
    targetLabel,
    'diff',
    Array.from(byFile.values()),
    Math.round(performance.now() - start),
  );
}

export function scanGitDiff(
  rangeOrPatch?: string,
  options: DiffScanOptions = {},
): ScanReport {
  if (rangeOrPatch && rangeOrPatch !== '-' && fs.existsSync(rangeOrPatch) && fs.statSync(rangeOrPatch).isFile()) {
    const patchText = fs.readFileSync(rangeOrPatch, 'utf8');
    return scanPatchText(patchText, rangeOrPatch, options);
  }

  const repoDir = path.resolve(options.repoDir || process.cwd());
  const gitArgs = ['diff', '--no-color', '--unified=0'];
  if (options.staged) gitArgs.push('--staged');
  if (rangeOrPatch && rangeOrPatch !== '-') gitArgs.push(rangeOrPatch);

  let diffOutput = '';
  try {
    diffOutput = execFileSync('git', gitArgs, {
      cwd: repoDir,
      encoding: 'utf8',
      maxBuffer: 16 * 1024 * 1024,
    });
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new Error(`Failed to execute git ${gitArgs.join(' ')} in ${repoDir}: ${msg}`);
  }

  let combinedPatch = diffOutput;
  if (options.includeCommits) {
    const logArgs = ['log', '-n', '5', '--format=commit %H%nSubject: %s%n%b'];
    if (rangeOrPatch && rangeOrPatch !== '-') logArgs.splice(1, 2, rangeOrPatch);
    try {
      const logOut = execFileSync('git', logArgs, {
        cwd: repoDir,
        encoding: 'utf8',
        maxBuffer: 4 * 1024 * 1024,
      });
      if (logOut.trim().length > 0) {
        combinedPatch = `${logOut}\n${diffOutput}`;
      }
    } catch {
      // ignore if repository has no commits yet
    }
  }

  const label = options.staged ? 'git diff --staged' : rangeOrPatch || 'git diff';
  return scanPatchText(combinedPatch, label, options);
}
