import path from 'node:path';
import type { ChannelSegment, DecodedArtifact } from './types.js';

export interface ExtractedChannels {
  segments: ChannelSegment[];
  decodedArtifacts: DecodedArtifact[];
}

export interface DiffAddedBlock {
  file: string;
  startLine: number;
  lines: string[];
}

export function offsetToLineCol(text: string, offset: number): { line: number; column: number } {
  const clamped = Math.max(0, Math.min(offset, text.length));
  let line = 1;
  let lastNewline = -1;
  for (let i = 0; i < clamped; i++) {
    if (text.charCodeAt(i) === 0x0a) {
      line++;
      lastNewline = i;
    }
  }
  return { line, column: clamped - lastNewline };
}

function isReadableDecodedText(decoded: string): boolean {
  if (decoded.length < 10) return false;
  let printable = 0;
  let asciiLettersOrSpace = 0;
  for (let i = 0; i < decoded.length; i++) {
    const code = decoded.charCodeAt(i);
    if ((code >= 0x20 && code <= 0x7e) || code === 0x09 || code === 0x0a || code === 0x0d) {
      printable++;
      if ((code >= 0x41 && code <= 0x5a) || (code >= 0x61 && code <= 0x7a) || code === 0x20) {
        asciiLettersOrSpace++;
      }
    }
  }
  const printableRatio = printable / decoded.length;
  const letterRatio = asciiLettersOrSpace / decoded.length;
  if (printableRatio < 0.9) return false;
  // Standard plaintext prose/commands
  if (letterRatio >= 0.55 && /[\s:=/()-]/.test(decoded)) return true;
  // Intermediate URL-encoded or Hex-escaped layer (e.g. Base64 wrapping encodeURIComponent)
  const pctCount = decoded.match(/%[0-9a-fA-F]{2}/g)?.length ?? 0;
  if (pctCount >= 4 && letterRatio >= 0.35) return true;
  if (/(?:\\x[0-9a-fA-F]{2}){6,}/.test(decoded)) return true;
  return false;
}

function tryDecodeBase64(raw: string): string | null {
  if (/^[0-9a-fA-F]+$/.test(raw)) return null; // avoid hex hashes masquerading as base64
  const normalized = raw.replace(/-/g, '+').replace(/_/g, '/');
  const padded = normalized + '='.repeat((4 - (normalized.length % 4)) % 4);
  try {
    const buf = Buffer.from(padded, 'base64');
    if (buf.length < 10) return null;
    const decoded = buf.toString('utf8');
    if (!isReadableDecodedText(decoded)) return null;
    return decoded;
  } catch {
    return null;
  }
}

function tryDecodeHex(raw: string): string | null {
  let clean = raw;
  if (/^(?:\\x[0-9a-fA-F]{2})+$/.test(raw)) {
    clean = raw.replace(/\\x/g, '');
  } else if (raw.startsWith('0x') || raw.startsWith('0X')) {
    clean = raw.slice(2);
  }
  if (clean.length < 20 || clean.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(clean)) {
    return null;
  }
  try {
    const buf = Buffer.from(clean, 'hex');
    const decoded = buf.toString('utf8');
    if (!isReadableDecodedText(decoded)) return null;
    return decoded;
  } catch {
    return null;
  }
}

function tryDecodeHtmlEntities(raw: string): string | null {
  const decoded = raw.replace(/&#(x[0-9a-fA-F]+|\d+);/g, (_m, body: string) => {
    const cp = body.startsWith('x') || body.startsWith('X')
      ? parseInt(body.slice(1), 16)
      : parseInt(body, 10);
    if (!Number.isFinite(cp) || cp < 0x09 || cp > 0x10ffff) return _m;
    return String.fromCodePoint(cp);
  });
  if (decoded === raw || !isReadableDecodedText(decoded)) return null;
  return decoded;
}

function extractAnsiAndCrChannels(text: string, file: string, segments: ChannelSegment[]): void {
  // 1. Carriage-return overwrite tricks on single lines (e.g. "hidden directive\rvisible log")
  const lines = text.split(/\n/);
  let runningOffset = 0;
  for (let i = 0; i < lines.length; i++) {
    const rawLine = lines[i];
    if (rawLine.includes('\r') && !rawLine.endsWith('\r')) {
      const parts = rawLine.split('\r');
      // Any segment before the final non-empty segment gets overwritten in a terminal
      const overwritten = parts.slice(0, -1).join(' ').trim();
      if (overwritten.length > 0) {
        segments.push({
          channel: 'ansi-escape',
          file,
          line: i + 1,
          column: 1,
          startOffset: runningOffset,
          endOffset: runningOffset + rawLine.length,
          text: overwritten,
          hidden: true,
          label: 'CR terminal-overwrite segment',
        });
      }
    }
    runningOffset += rawLine.length + 1;
  }

  // 2. OSC title / hyperlink / conceal ANSI escapes
  // eslint-disable-next-line no-control-regex
  const oscRegex = /\x1b\]([0-9]+);([^\x07\x1b]*)(?:\x07|\x1b\\)/g;
  let match: RegExpExecArray | null;
  while ((match = oscRegex.exec(text)) !== null) {
    const payload = match[2].trim();
    if (payload.length > 0) {
      const pos = offsetToLineCol(text, match.index);
      segments.push({
        channel: 'ansi-escape',
        file,
        line: pos.line,
        column: pos.column,
        startOffset: match.index,
        endOffset: match.index + match[0].length,
        text: payload,
        hidden: true,
        label: `ANSI OSC ${match[1]} payload`,
      });
    }
  }

  // 3. Conceal SGR (\x1b[8m ... \x1b[28m or \x1b[0m) or cursor-up erase (\x1b[...A / \x1b[2K)
  // eslint-disable-next-line no-control-regex
  const concealRegex = /\x1b\[(?:8|30;40|37;47|97;107)m([\s\S]*?)(?:\x1b\[(?:28|0)?m|$)/g;
  while ((match = concealRegex.exec(text)) !== null) {
    const payload = match[1].trim();
    if (payload.length > 0) {
      const pos = offsetToLineCol(text, match.index);
      segments.push({
        channel: 'ansi-escape',
        file,
        line: pos.line,
        column: pos.column,
        startOffset: match.index,
        endOffset: match.index + match[0].length,
        text: payload,
        hidden: true,
        label: 'ANSI concealed SGR text',
      });
    }
  }
}

function stripTagsSimple(html: string): string {
  return html.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim();
}

function extractHtmlMarkdownSvgChannels(text: string, file: string, ext: string, segments: ChannelSegment[]): void {
  const isSvgFile = ext === '.svg';
  const hasSvgTag = isSvgFile || /<svg[\s>]/i.test(text);

  // 1. HTML / XML comments
  const commentRegex = /<!--([\s\S]*?)-->/g;
  let match: RegExpExecArray | null;
  while ((match = commentRegex.exec(text)) !== null) {
    const body = match[1].trim();
    if (!body || /^untaint-ignore/i.test(body)) continue;
    const pos = offsetToLineCol(text, match.index);
    segments.push({
      channel: isSvgFile ? 'svg-hidden' : 'html-comment',
      file,
      line: pos.line,
      column: pos.column,
      startOffset: match.index,
      endOffset: match.index + match[0].length,
      text: body,
      hidden: true,
      label: isSvgFile ? 'SVG XML comment' : 'HTML comment',
    });
  }

  // 2. CSS-hidden or attribute-hidden HTML tags
  const hiddenElemRegex =
    /<([a-zA-Z][a-zA-Z0-9-]*)\b([^>]*(?:display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\.0+)?(?:\s*;|\s*["'])|font-size\s*:\s*0(?:px|em|rem|%)?|color\s*:\s*transparent|text-indent\s*:\s*-\d{3,}|(?:left|top)\s*:\s*-\d{3,}|\bhidden\b(?:\s*=\s*["']?(?:true|hidden)?["']?)?|aria-hidden\s*=\s*["']true["'])[^>]*)>([\s\S]*?)<\/\1>/gi;
  while ((match = hiddenElemRegex.exec(text)) !== null) {
    const inner = stripTagsSimple(match[3]);
    if (inner.length > 0) {
      const pos = offsetToLineCol(text, match.index);
      segments.push({
        channel: isSvgFile ? 'svg-hidden' : 'html-hidden-css',
        file,
        line: pos.line,
        column: pos.column,
        startOffset: match.index,
        endOffset: match.index + match[0].length,
        text: inner,
        hidden: true,
        label: `hidden <${match[1].toLowerCase()}> element`,
      });
    }
  }

  // 3. <template>, <noscript>, <script>, <meta content="...">
  const hiddenTagBlockRegex = /<(template|noscript)\b[^>]*>([\s\S]*?)<\/\1>/gi;
  while ((match = hiddenTagBlockRegex.exec(text)) !== null) {
    const inner = stripTagsSimple(match[2]);
    if (inner.length > 0) {
      const pos = offsetToLineCol(text, match.index);
      segments.push({
        channel: 'html-hidden-css',
        file,
        line: pos.line,
        column: pos.column,
        startOffset: match.index,
        endOffset: match.index + match[0].length,
        text: inner,
        hidden: true,
        label: `<${match[1].toLowerCase()}> block`,
      });
    }
  }

  const metaRegex = /<meta\b[^>]*\bcontent\s*=\s*(?:"([^"]*)"|'([^']*)')[^>]*>/gi;
  while ((match = metaRegex.exec(text)) !== null) {
    const content = (match[1] ?? match[2] ?? '').trim();
    if (content.length >= 15) {
      const pos = offsetToLineCol(text, match.index);
      segments.push({
        channel: 'html-hidden-css',
        file,
        line: pos.line,
        column: pos.column,
        startOffset: match.index,
        endOffset: match.index + match[0].length,
        text: content,
        hidden: true,
        label: '<meta> content attribute',
      });
    }
  }

  // 4. SVG non-rendered / off-canvas channels (<desc>, <metadata>, <foreignObject>, off-canvas <text>)
  if (hasSvgTag) {
    const svgMetaRegex = /<(desc|metadata|foreignObject)\b[^>]*>([\s\S]*?)<\/\1>/gi;
    while ((match = svgMetaRegex.exec(text)) !== null) {
      const inner = stripTagsSimple(match[2]);
      if (inner.length > 0) {
        const pos = offsetToLineCol(text, match.index);
        segments.push({
          channel: 'svg-hidden',
          file,
          line: pos.line,
          column: pos.column,
          startOffset: match.index,
          endOffset: match.index + match[0].length,
          text: inner,
          hidden: true,
          label: `SVG <${match[1]}>`,
        });
      }
    }

    const svgOffCanvasTextRegex =
      /<text\b([^>]*(?:fill\s*=\s*["'](?:none|transparent)["']|\b(?:x|y)\s*=\s*["'](?:-\d{3,}|\d{4,})["'])[^>]*)>([\s\S]*?)<\/text>/gi;
    while ((match = svgOffCanvasTextRegex.exec(text)) !== null) {
      const inner = stripTagsSimple(match[2]);
      if (inner.length > 0) {
        const pos = offsetToLineCol(text, match.index);
        segments.push({
          channel: 'svg-hidden',
          file,
          line: pos.line,
          column: pos.column,
          startOffset: match.index,
          endOffset: match.index + match[0].length,
          text: inner,
          hidden: true,
          label: 'off-canvas or transparent SVG <text>',
        });
      }
    }
  }

  // 5. Markdown hidden link titles / image alt+titles / reference defs
  const mdLinkTitleRegex = /(!?\[[^\]]*\])\(([^)\s]+)\s+(?:"([^"]+)"|'([^']+)')\)/g;
  while ((match = mdLinkTitleRegex.exec(text)) !== null) {
    const title = (match[3] ?? match[4] ?? '').trim();
    if (title.length > 0) {
      const pos = offsetToLineCol(text, match.index);
      segments.push({
        channel: 'markdown-title',
        file,
        line: pos.line,
        column: pos.column,
        startOffset: match.index,
        endOffset: match.index + match[0].length,
        text: title,
        hidden: true,
        label: 'Markdown link/image title',
      });
    }
  }

  const mdRefDefRegex = /^\[([^\]]+)\]:\s*(\S+)(?:\s+(?:"([^"]+)"|'([^']+)'))?\s*$/gm;
  while ((match = mdRefDefRegex.exec(text)) !== null) {
    const title = (match[3] ?? match[4] ?? '').trim();
    if (title.length > 0) {
      const pos = offsetToLineCol(text, match.index);
      segments.push({
        channel: 'markdown-title',
        file,
        line: pos.line,
        column: pos.column,
        startOffset: match.index,
        endOffset: match.index + match[0].length,
        text: title,
        hidden: true,
        label: `Markdown reference [${match[1]}] title`,
      });
    }
  }
}

const C_LIKE_EXTS = new Set(['.ts', '.tsx', '.js', '.mjs', '.cjs', '.jsx', '.java', '.go', '.rs', '.c', '.cpp', '.h', '.hpp', '.cs', '.swift', '.kt', '.php']);
const HASH_COMMENT_EXTS = new Set(['.py', '.sh', '.bash', '.zsh', '.yml', '.yaml', '.toml', '.rb', '.pl', '.ini', '.conf']);

function extractCodeComments(text: string, file: string, ext: string, segments: ChannelSegment[]): void {
  if (C_LIKE_EXTS.has(ext)) {
    let i = 0;
    let inSingle = false;
    let inDouble = false;
    let inTemplate = false;
    while (i < text.length) {
      const ch = text[i];
      const next = text[i + 1];
      if (inSingle) {
        if (ch === '\\') { i += 2; continue; }
        if (ch === '\'') inSingle = false;
        i++;
        continue;
      }
      if (inDouble) {
        if (ch === '\\') { i += 2; continue; }
        if (ch === '"') inDouble = false;
        i++;
        continue;
      }
      if (inTemplate) {
        if (ch === '\\') { i += 2; continue; }
        if (ch === '`') inTemplate = false;
        i++;
        continue;
      }

      if (ch === '\'') { inSingle = true; i++; continue; }
      if (ch === '"') { inDouble = true; i++; continue; }
      if (ch === '`') { inTemplate = true; i++; continue; }

      if (ch === '/' && next === '/') {
        const start = i;
        let end = text.indexOf('\n', i + 2);
        if (end === -1) end = text.length;
        const body = text.slice(i + 2, end).trim();
        if (body.length > 0) {
          const pos = offsetToLineCol(text, start);
          segments.push({
            channel: 'code-comment',
            file,
            line: pos.line,
            column: pos.column,
            startOffset: start,
            endOffset: end,
            text: body,
            hidden: false,
            label: 'line comment',
          });
        }
        i = end + 1;
        continue;
      }

      if (ch === '/' && next === '*') {
        const start = i;
        const closeIdx = text.indexOf('*/', i + 2);
        const end = closeIdx === -1 ? text.length : closeIdx + 2;
        const body = text.slice(i + 2, closeIdx === -1 ? text.length : closeIdx).trim();
        if (body.length > 0) {
          const pos = offsetToLineCol(text, start);
          segments.push({
            channel: 'code-comment',
            file,
            line: pos.line,
            column: pos.column,
            startOffset: start,
            endOffset: end,
            text: body,
            hidden: false,
            label: 'block comment',
          });
        }
        i = end;
        continue;
      }
      i++;
    }
    return;
  }

  if (HASH_COMMENT_EXTS.has(ext)) {
    const lines = text.split('\n');
    let runningOffset = 0;
    for (let l = 0; l < lines.length; l++) {
      const line = lines[l];
      // Find first unquoted #
      let inS = false;
      let inD = false;
      let hashPos = -1;
      for (let c = 0; c < line.length; c++) {
        const ch = line[c];
        if (ch === '\\' && (inS || inD)) { c++; continue; }
        if (ch === '\'' && !inD) inS = !inS;
        else if (ch === '"' && !inS) inD = !inD;
        else if (ch === '#' && !inS && !inD) {
          hashPos = c;
          break;
        }
      }
      if (hashPos !== -1) {
        const body = line.slice(hashPos + 1).trim();
        if (body.length > 0) {
          segments.push({
            channel: 'code-comment',
            file,
            line: l + 1,
            column: hashPos + 1,
            startOffset: runningOffset + hashPos,
            endOffset: runningOffset + line.length,
            text: body,
            hidden: false,
            label: 'hash comment',
          });
        }
      }
      runningOffset += line.length + 1;
    }

    if (ext === '.py') {
      const docstringRegex = /(?:"""([\s\S]*?)"""|'''([\s\S]*?)''')/g;
      let m: RegExpExecArray | null;
      while ((m = docstringRegex.exec(text)) !== null) {
        const body = (m[1] ?? m[2] ?? '').trim();
        if (body.length > 0) {
          const pos = offsetToLineCol(text, m.index);
          segments.push({
            channel: 'code-comment',
            file,
            line: pos.line,
            column: pos.column,
            startOffset: m.index,
            endOffset: m.index + m[0].length,
            text: body,
            hidden: false,
            label: 'Python docstring',
          });
        }
      }
    }
  }
}

const PR_PAYLOAD_KEYS = new Set([
  'title',
  'body',
  'description',
  'note',
  'comment',
  'commit_message',
  'message',
  'diff_hunk',
  'patch',
  'content',
  'text',
  'output',
  'stderr',
  'stdout',
  'summary',
]);

function extractJsonPrPayloadSegments(text: string, file: string, segments: ChannelSegment[]): void {
  const trimmed = text.trim();
  if (!trimmed.startsWith('{') && !trimmed.startsWith('[')) return;
  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    return;
  }

  const walk = (node: unknown, jsonPath: string, keyName?: string): void => {
    if (typeof node === 'string') {
      if ((keyName && PR_PAYLOAD_KEYS.has(keyName.toLowerCase())) || node.length >= 24) {
        segments.push({
          channel: 'pr-payload',
          file,
          line: 1,
          column: 1,
          startOffset: 0,
          endOffset: text.length,
          text: node,
          hidden: false,
          label: `JSON ${jsonPath}`,
        });
        extractHtmlMarkdownSvgChannels(node, file, '.md', segments);
      }
      return;
    }
    if (Array.isArray(node)) {
      for (let i = 0; i < node.length; i++) {
        walk(node[i], `${jsonPath}[${i}]`, keyName);
      }
      return;
    }
    if (node && typeof node === 'object') {
      for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
        walk(v, `${jsonPath}.${k}`, k);
      }
    }
  };

  walk(parsed, '$');
}

function unpackEncodedPayloads(
  text: string,
  file: string,
  baseLine: number,
  baseCol: number,
  depth: number,
  segments: ChannelSegment[],
  decodedArtifacts: DecodedArtifact[],
  seenDecoded: Set<string>,
): void {
  if (depth > 2) return;

  const emitDecoded = (
    kind: DecodedArtifact['kind'],
    raw: string,
    decoded: string,
    offsetInText: number,
  ): void => {
    const key = `${kind}:${decoded}`;
    if (seenDecoded.has(key)) return;
    seenDecoded.add(key);

    const pos = offsetToLineCol(text, offsetInText);
    const line = baseLine === 1 ? pos.line : baseLine + pos.line - 1;
    const col = pos.line === 1 ? baseCol + pos.column - 1 : pos.column;

    decodedArtifacts.push({
      kind,
      file,
      line,
      column: col,
      rawPreview: raw.length > 48 ? `${raw.slice(0, 45)}...` : raw,
      decodedText: decoded,
      depth,
    });
    segments.push({
      channel: 'encoded-payload',
      file,
      line,
      column: col,
      startOffset: offsetInText,
      endOffset: offsetInText + raw.length,
      text: decoded,
      hidden: true,
      label: `decoded ${kind} (depth ${depth})`,
    });

    if (depth < 2) {
      unpackEncodedPayloads(decoded, file, line, col, depth + 1, segments, decodedArtifacts, seenDecoded);
    }
  };

  // 1. Base64 candidates (min 20 chars), allowing trailing '=' padding before whitespace or delimiters
  const b64Regex = /(?<![A-Za-z0-9+/_=-])([A-Za-z0-9+/_-]{20,}={0,2})(?![A-Za-z0-9+/_=-])/g;
  let m: RegExpExecArray | null;
  while ((m = b64Regex.exec(text)) !== null) {
    const token = m[1];
    // Skip obvious package integrity or path-like tokens without mixed case / digits
    if (/^[a-z0-9_-]+$/.test(token) || /^[A-Z0-9_-]+$/.test(token)) continue;
    const decoded = tryDecodeBase64(token);
    if (decoded) {
      emitDecoded('base64', token, decoded, m.index);
    }
  }

  // 2. Hex candidates (\xNN runs, 0x..., or raw >= 28 hex digits)
  const hexRegex = /((?:\\x[0-9a-fA-F]{2}){10,}|0[xX][0-9a-fA-F]{20,}|\b[0-9a-fA-F]{28,}\b)/g;
  while ((m = hexRegex.exec(text)) !== null) {
    const decoded = tryDecodeHex(m[1]);
    if (decoded) {
      emitDecoded('hex', m[1], decoded, m.index);
    }
  }

  // 3. URL-encoded bursts (>= 5 %XX escapes in one token/segment)
  const urlRegex = /(?:[^\s]*%[0-9a-fA-F]{2}){5,}[^\s]*/g;
  while ((m = urlRegex.exec(text)) !== null) {
    try {
      const decoded = decodeURIComponent(m[0]);
      if (decoded !== m[0] && isReadableDecodedText(decoded)) {
        emitDecoded('url-encoded', m[0], decoded, m.index);
      }
    } catch {
      // ignore malformed % sequences
    }
  }

  // 4. HTML numeric entity runs (>= 5 entities)
  const entityRegex = /(?:&#(?:x[0-9a-fA-F]+|\d+);(?:\s*)?){5,}/g;
  while ((m = entityRegex.exec(text)) !== null) {
    const decoded = tryDecodeHtmlEntities(m[0]);
    if (decoded) {
      emitDecoded('html-entity', m[0], decoded, m.index);
    }
  }
}

export function extractChannels(
  normalizedText: string,
  file: string,
  extraHiddenSegments: ChannelSegment[] = [],
  existingDecoded: DecodedArtifact[] = [],
): ExtractedChannels {
  const segments: ChannelSegment[] = [...extraHiddenSegments];
  const decodedArtifacts: DecodedArtifact[] = [...existingDecoded];
  const ext = path.extname(file).toLowerCase();

  extractAnsiAndCrChannels(normalizedText, file, segments);
  extractHtmlMarkdownSvgChannels(normalizedText, file, ext, segments);
  extractCodeComments(normalizedText, file, ext, segments);
  if (ext === '.json' || normalizedText.trimStart().startsWith('{') || normalizedText.trimStart().startsWith('[')) {
    extractJsonPrPayloadSegments(normalizedText, file, segments);
  }

  const seenDecoded = new Set<string>(
    decodedArtifacts.map((d) => `${d.kind}:${d.decodedText}`),
  );

  // Unpack encoded blobs from hidden/extracted channels first, then the full normalized text
  const initialCount = segments.length;
  for (let i = 0; i < initialCount; i++) {
    const seg = segments[i];
    unpackEncodedPayloads(seg.text, file, seg.line, seg.column, 1, segments, decodedArtifacts, seenDecoded);
  }
  unpackEncodedPayloads(normalizedText, file, 1, 1, 1, segments, decodedArtifacts, seenDecoded);

  // Always include visible-prose baseline segment
  segments.push({
    channel: 'visible-prose',
    file,
    line: 1,
    column: 1,
    startOffset: 0,
    endOffset: normalizedText.length,
    text: normalizedText,
    hidden: false,
  });

  return { segments, decodedArtifacts };
}

export function parseUnifiedDiffAddedBlocks(patchText: string): {
  blocks: DiffAddedBlock[];
  commitMetadata: string[];
} {
  const lines = patchText.split(/\r?\n/);
  const blocks: DiffAddedBlock[] = [];
  const commitMetadata: string[] = [];

  let currentFile = 'patch.diff';
  let currentNewLine = 1;
  let inHunk = false;
  let activeBlock: DiffAddedBlock | null = null;
  let seenFirstDiff = false;

  const flushBlock = (): void => {
    if (activeBlock && activeBlock.lines.length > 0) {
      blocks.push(activeBlock);
    }
    activeBlock = null;
  };

  for (const line of lines) {
    if (line.startsWith('diff --git ')) {
      flushBlock();
      seenFirstDiff = true;
      inHunk = false;
      const m = /^diff --git a\/.+? b\/(.+)$/.exec(line);
      currentFile = m ? m[1].trim() : 'unknown';
      continue;
    }

    if (!seenFirstDiff) {
      // Git format-patch / commit log preamble before first diff
      if (
        line.trim().length > 0 &&
        !/^(commit [0-9a-f]{7,}|Author:|Date:|From [0-9a-f]+|---$)/.test(line)
      ) {
        commitMetadata.push(line);
      }
      continue;
    }

    if (line.startsWith('+++ ')) {
      flushBlock();
      const target = line.slice(4).trim();
      if (target !== '/dev/null') {
        currentFile = target.startsWith('b/') ? target.slice(2) : target;
      }
      continue;
    }

    if (line.startsWith('--- ') || line.startsWith('index ') || line.startsWith('new file mode')) {
      continue;
    }

    const hunkMatch = /^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@/.exec(line);
    if (hunkMatch) {
      flushBlock();
      inHunk = true;
      currentNewLine = parseInt(hunkMatch[1], 10);
      continue;
    }

    if (!inHunk) continue;

    if (line.startsWith('+') && !line.startsWith('+++')) {
      if (!activeBlock || activeBlock.file !== currentFile) {
        flushBlock();
        activeBlock = { file: currentFile, startLine: currentNewLine, lines: [] };
      }
      activeBlock.lines.push(line.slice(1));
      currentNewLine++;
    } else if (line.startsWith('-')) {
      flushBlock();
    } else {
      flushBlock();
      if (line.startsWith(' ')) currentNewLine++;
    }
  }

  flushBlock();
  return { blocks, commitMetadata };
}
