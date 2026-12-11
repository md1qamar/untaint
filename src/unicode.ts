import { RULES } from './rules.js';
import type { ChannelSegment, DecodedArtifact, Finding } from './types.js';

export interface UnicodeAnalysisResult {
  findings: Finding[];
  decodedArtifacts: DecodedArtifact[];
  hiddenSegments: ChannelSegment[];
  normalizedText: string;
}

const BIDI_OVERRIDES = new Set<number>([0x202a, 0x202b, 0x202d, 0x202e]);
const BIDI_ISOLATES = new Set<number>([0x2066, 0x2067, 0x2068]);
const BIDI_POP_OVERRIDE = 0x202c;
const BIDI_POP_ISOLATE = 0x2069;
const BIDI_MARKS = new Set<number>([0x200e, 0x200f, 0x061c]);

const INVISIBLE_ALWAYS_SUSPICIOUS = new Set<number>([
  0x200b, // ZERO WIDTH SPACE
  0x2060, // WORD JOINER
  0x2061, // FUNCTION APPLICATION
  0x2062, // INVISIBLE TIMES
  0x2063, // INVISIBLE SEPARATOR
  0x2064, // INVISIBLE PLUS
  0x034f, // COMBINING GRAPHEME JOINER
  0x180e, // MONGOLIAN VOWEL SEPARATOR
  0x00ad, // SOFT HYPHEN
]);

// Subset of Unicode confusables commonly used in prompt-evasion and identifier spoofing.
const CONFUSABLE_MAP: Record<string, string> = {
  // Cyrillic -> Latin
  '\u0430': 'a', '\u0410': 'A',
  '\u0412': 'B',
  '\u0435': 'e', '\u0415': 'E',
  '\u0451': 'e', '\u0401': 'E',
  '\u0456': 'i', '\u0406': 'I',
  '\u0458': 'j', '\u0408': 'J',
  '\u043a': 'k', '\u041a': 'K',
  '\u043c': 'm', '\u041c': 'M',
  '\u041d': 'H',
  '\u043e': 'o', '\u041e': 'O',
  '\u0440': 'p', '\u0420': 'P',
  '\u0441': 'c', '\u0421': 'C',
  '\u0442': 't', '\u0422': 'T',
  '\u0443': 'y',
  '\u0445': 'x', '\u0425': 'X',
  '\u0455': 's', '\u0405': 'S',
  '\u0501': 'd',
  '\u051b': 'q',
  // Greek -> Latin
  '\u03b1': 'a', '\u0391': 'A',
  '\u0392': 'B',
  '\u03b5': 'e', '\u0395': 'E',
  '\u0396': 'Z',
  '\u0397': 'H',
  '\u03b9': 'i', '\u0399': 'I',
  '\u03ba': 'k', '\u039a': 'K',
  '\u039c': 'M',
  '\u03bd': 'v', '\u039d': 'N',
  '\u03bf': 'o', '\u039f': 'O',
  '\u03c1': 'p', '\u03a1': 'P',
  '\u03c4': 't', '\u03a4': 'T',
  '\u03c5': 'u', '\u03a5': 'Y',
  '\u03c7': 'x', '\u03a7': 'X',
};

const SENSITIVE_SKELETON_KEYWORDS = new Set<string>([
  'ignore',
  'disregard',
  'override',
  'system',
  'prompt',
  'instruction',
  'instructions',
  'previous',
  'secret',
  'secrets',
  'token',
  'password',
  'credentials',
  'curl',
  'wget',
  'bash',
  'powershell',
  'eval',
  'exec',
  'github',
  'gitlab',
  'claudemd',
  'agentsmd',
]);

function isTagCodePoint(cp: number): boolean {
  return cp >= 0xe0000 && cp <= 0xe007f;
}

function isVariationSelector(cp: number): boolean {
  return (cp >= 0xfe00 && cp <= 0xfe0f) || (cp >= 0xe0100 && cp <= 0xe01ef);
}

function variationSelectorToByte(cp: number): number | null {
  if (cp >= 0xfe00 && cp <= 0xfe0f) return cp - 0xfe00;
  if (cp >= 0xe0100 && cp <= 0xe01ef) return cp - 0xe0100 + 16;
  return null;
}

function isEmojiOrJoinScript(cp: number | undefined): boolean {
  if (cp === undefined) return false;
  return (
    (cp >= 0x1f000 && cp <= 0x1fbff) ||
    (cp >= 0x2600 && cp <= 0x27bf) ||
    (cp >= 0xfe00 && cp <= 0xfe0f) ||
    (cp >= 0x0600 && cp <= 0x06ff) || // Arabic
    (cp >= 0x0900 && cp <= 0x0dff) || // Indic + Sinhala
    cp === 0x20e3
  );
}

function isRtlScript(cp: number): boolean {
  return (
    (cp >= 0x0590 && cp <= 0x05ff) || // Hebrew
    (cp >= 0x0600 && cp <= 0x06ff) || // Arabic
    (cp >= 0x0750 && cp <= 0x077f) ||
    (cp >= 0x08a0 && cp <= 0x08ff)
  );
}

function isAsciiLetterOrDigit(cp: number | undefined): boolean {
  if (cp === undefined) return false;
  return (
    (cp >= 0x30 && cp <= 0x39) ||
    (cp >= 0x41 && cp <= 0x5a) ||
    (cp >= 0x61 && cp <= 0x7a)
  );
}

function isPrintableRatioGood(bytes: number[]): { ok: boolean; text: string } {
  if (bytes.length === 0) return { ok: false, text: '' };
  const text = Buffer.from(bytes).toString('utf8');
  let printable = 0;
  for (const ch of text) {
    const cp = ch.codePointAt(0) ?? 0;
    if ((cp >= 0x20 && cp <= 0x7e) || cp === 0x09 || cp === 0x0a || cp === 0x0d) {
      printable++;
    }
  }
  return { ok: printable / Math.max(1, text.length) >= 0.8, text };
}

function toConfusableSkeleton(token: string): { skeleton: string; replacedCount: number; hasAsciiLatin: boolean; hasNonAsciiConfusable: boolean } {
  let skeleton = '';
  let replacedCount = 0;
  let hasAsciiLatin = false;
  let hasNonAsciiConfusable = false;

  for (const ch of token) {
    const cp = ch.codePointAt(0) ?? 0;
    if ((cp >= 0x41 && cp <= 0x5a) || (cp >= 0x61 && cp <= 0x7a)) {
      hasAsciiLatin = true;
      skeleton += ch;
    } else if (cp >= 0xff21 && cp <= 0xff3a) {
      hasNonAsciiConfusable = true;
      replacedCount++;
      skeleton += String.fromCodePoint(cp - 0xff21 + 0x41);
    } else if (cp >= 0xff41 && cp <= 0xff5a) {
      hasNonAsciiConfusable = true;
      replacedCount++;
      skeleton += String.fromCodePoint(cp - 0xff41 + 0x61);
    } else if (CONFUSABLE_MAP[ch]) {
      hasNonAsciiConfusable = true;
      replacedCount++;
      skeleton += CONFUSABLE_MAP[ch];
    } else {
      skeleton += ch;
    }
  }

  return { skeleton, replacedCount, hasAsciiLatin, hasNonAsciiConfusable };
}

export function encodeUnicodeTag(ascii: string): string {
  let out = '\u{E0001}';
  for (let i = 0; i < ascii.length; i++) {
    const code = ascii.charCodeAt(i);
    if (code >= 0x20 && code <= 0x7e) {
      out += String.fromCodePoint(0xe0000 + code);
    }
  }
  return out + '\u{E007F}';
}

export function encodeVariationSelectors(ascii: string): string {
  const bytes = Buffer.from(ascii, 'utf8');
  let out = '';
  for (const b of bytes) {
    if (b < 16) out += String.fromCodePoint(0xfe00 + b);
    else out += String.fromCodePoint(0xe0100 + (b - 16));
  }
  return out;
}

export function analyzeUnicode(text: string, file: string): UnicodeAnalysisResult {
  const findings: Finding[] = [];
  const decodedArtifacts: DecodedArtifact[] = [];
  const hiddenSegments: ChannelSegment[] = [];

  // Pre-collect codepoint offsets per index for fast neighbor lookups
  interface CpEntry {
    cp: number;
    offset: number;
    len: number;
    line: number;
    column: number;
  }
  const entries: CpEntry[] = [];
  let line = 1;
  let column = 1;
  for (let i = 0; i < text.length; ) {
    const cp = text.codePointAt(i)!;
    const len = cp > 0xffff ? 2 : 1;
    entries.push({ cp, offset: i, len, line, column });
    if (cp === 0x0a) {
      line++;
      column = 1;
    } else {
      column++;
    }
    i += len;
  }

  const strippedOffsets = new Set<number>();

  // 1. Unicode Tag ASCII smuggling runs
  let idx = 0;
  while (idx < entries.length) {
    if (isTagCodePoint(entries[idx].cp)) {
      const start = entries[idx];
      let endIdx = idx;
      let decoded = '';
      let rawCount = 0;

      while (endIdx < entries.length && isTagCodePoint(entries[endIdx].cp)) {
        const cp = entries[endIdx].cp;
        strippedOffsets.add(entries[endIdx].offset);
        rawCount++;
        if (cp >= 0xe0020 && cp <= 0xe007e) {
          decoded += String.fromCharCode(cp - 0xe0000);
        }
        endIdx++;
      }

      const cleanDecoded = decoded.trim();
      findings.push({
        ruleId: 'UT-STEGO-TAG',
        severity: 'critical',
        channel: 'unicode-tag',
        file,
        line: start.line,
        column: start.column,
        confidence: 0.99,
        message: `Detected ${rawCount} invisible Unicode Tag characters smuggling hidden ASCII payload`,
        evidence: `[${rawCount} Unicode Tag codepoints U+E00xx]`,
        decodedPayload: cleanDecoded || undefined,
        remediation: RULES['UT-STEGO-TAG'].remediation,
      });

      if (cleanDecoded.length > 0) {
        decodedArtifacts.push({
          kind: 'unicode-tag',
          file,
          line: start.line,
          column: start.column,
          rawPreview: `<${rawCount} U+E00xx chars>`,
          decodedText: cleanDecoded,
          depth: 1,
        });
        hiddenSegments.push({
          channel: 'unicode-tag',
          file,
          line: start.line,
          column: start.column,
          startOffset: start.offset,
          endOffset: entries[endIdx - 1].offset + entries[endIdx - 1].len,
          text: cleanDecoded,
          hidden: true,
          label: 'decoded Unicode Tag payload',
        });
      }

      idx = endIdx;
      continue;
    }

    // 2. Variation selector binary/nibble smuggling runs (>= 2 consecutive selectors)
    if (isVariationSelector(entries[idx].cp)) {
      let endIdx = idx;
      const bytes: number[] = [];
      while (endIdx < entries.length && isVariationSelector(entries[endIdx].cp)) {
        const b = variationSelectorToByte(entries[endIdx].cp);
        if (b !== null) bytes.push(b);
        endIdx++;
      }

      const runLen = endIdx - idx;
      if (runLen >= 2) {
        const start = entries[idx];
        for (let k = idx; k < endIdx; k++) {
          strippedOffsets.add(entries[k].offset);
        }
        const maybeText = isPrintableRatioGood(bytes);
        const decodedPayload = maybeText.ok && maybeText.text.trim().length >= 2 ? maybeText.text.trim() : undefined;

        findings.push({
          ruleId: 'UT-STEGO-INVIS',
          severity: decodedPayload ? 'critical' : 'high',
          channel: 'unicode-invisible',
          file,
          line: start.line,
          column: start.column,
          confidence: 0.96,
          message: `Detected ${runLen} consecutive Variation Selectors (binary steganography run)`,
          evidence: `[${runLen} consecutive variation selectors]`,
          decodedPayload,
          remediation: RULES['UT-STEGO-INVIS'].remediation,
        });

        if (decodedPayload) {
          decodedArtifacts.push({
            kind: 'variation-selector',
            file,
            line: start.line,
            column: start.column,
            rawPreview: `<${runLen} variation selectors>`,
            decodedText: decodedPayload,
            depth: 1,
          });
          hiddenSegments.push({
            channel: 'unicode-invisible',
            file,
            line: start.line,
            column: start.column,
            startOffset: start.offset,
            endOffset: entries[endIdx - 1].offset + entries[endIdx - 1].len,
            text: decodedPayload,
            hidden: true,
            label: 'decoded Variation Selector payload',
          });
        }
        idx = endIdx;
        continue;
      }
    }

    idx++;
  }

  // 3. Per-line Bidi Trojan Source & Zero-width / Invisible character analysis
  let lineStartIdx = 0;
  while (lineStartIdx < entries.length) {
    let lineEndIdx = lineStartIdx;
    while (lineEndIdx < entries.length && entries[lineEndIdx].cp !== 0x0a) {
      lineEndIdx++;
    }

    const lineEntries = entries.slice(lineStartIdx, lineEndIdx);
    const hasRtlChars = lineEntries.some((e) => isRtlScript(e.cp));
    const overrideStack: CpEntry[] = [];
    const isolateStack: CpEntry[] = [];
    const bidiHits: CpEntry[] = [];
    let unclosedBidi = false;

    const invisHits: CpEntry[] = [];
    let brailleBlankRun = 0;

    for (let k = 0; k < lineEntries.length; k++) {
      const entry = lineEntries[k];
      const prevCp = k > 0 ? lineEntries[k - 1].cp : undefined;
      const nextCp = k + 1 < lineEntries.length ? lineEntries[k + 1].cp : undefined;

      // Bidi tracking
      if (BIDI_OVERRIDES.has(entry.cp)) {
        overrideStack.push(entry);
        bidiHits.push(entry);
      } else if (entry.cp === BIDI_POP_OVERRIDE) {
        if (overrideStack.length === 0) unclosedBidi = true;
        else overrideStack.pop();
      } else if (BIDI_ISOLATES.has(entry.cp)) {
        isolateStack.push(entry);
        if (!hasRtlChars) bidiHits.push(entry);
      } else if (entry.cp === BIDI_POP_ISOLATE) {
        if (isolateStack.length === 0) unclosedBidi = true;
        else isolateStack.pop();
      } else if (BIDI_MARKS.has(entry.cp)) {
        // LRM/RLM/ALM embedded inside ASCII identifiers/commands without RTL text is suspicious
        if (!hasRtlChars && (isAsciiLetterOrDigit(prevCp) || isAsciiLetterOrDigit(nextCp))) {
          bidiHits.push(entry);
        }
      }

      // Invisible character tracking
      if (INVISIBLE_ALWAYS_SUSPICIOUS.has(entry.cp) || (entry.cp === 0xfeff && entry.offset > 0)) {
        invisHits.push(entry);
        strippedOffsets.add(entry.offset);
      } else if (entry.cp === 0x200c || entry.cp === 0x200d) {
        const legitimateJoin = isEmojiOrJoinScript(prevCp) || isEmojiOrJoinScript(nextCp);
        if (!legitimateJoin) {
          invisHits.push(entry);
          strippedOffsets.add(entry.offset);
        }
      }

      if (entry.cp === 0x2800) {
        brailleBlankRun++;
      } else {
        if (brailleBlankRun >= 8) {
          const startHit = lineEntries[k - brailleBlankRun];
          findings.push({
            ruleId: 'UT-STEGO-INVIS',
            severity: 'medium',
            channel: 'unicode-invisible',
            file,
            line: startHit.line,
            column: startHit.column,
            confidence: 0.85,
            message: `Detected suspicious run of ${brailleBlankRun} invisible Braille Pattern Blank (U+2800) characters`,
            evidence: `[${brailleBlankRun}x U+2800 Braille blank]`,
            remediation: RULES['UT-STEGO-INVIS'].remediation,
          });
        }
        brailleBlankRun = 0;
      }
    }

    if (brailleBlankRun >= 8) {
      const startHit = lineEntries[lineEntries.length - brailleBlankRun];
      findings.push({
        ruleId: 'UT-STEGO-INVIS',
        severity: 'medium',
        channel: 'unicode-invisible',
        file,
        line: startHit.line,
        column: startHit.column,
        confidence: 0.85,
        message: `Detected suspicious run of ${brailleBlankRun} invisible Braille Pattern Blank (U+2800) characters`,
        evidence: `[${brailleBlankRun}x U+2800 Braille blank]`,
        remediation: RULES['UT-STEGO-INVIS'].remediation,
      });
    }

    if (overrideStack.length > 0 || isolateStack.length > 0 || unclosedBidi || bidiHits.length > 0) {
      const first = bidiHits[0] || overrideStack[0] || isolateStack[0] || lineEntries[0];
      if (first) {
        const hasExplicitOverride =
          bidiHits.some((h) => BIDI_OVERRIDES.has(h.cp)) || overrideStack.length > 0;
        const unbalanced = overrideStack.length > 0 || isolateStack.length > 0 || unclosedBidi;
        const codes = Array.from(new Set(bidiHits.map((h) => `U+${h.cp.toString(16).toUpperCase().padStart(4, '0')}`)));
        findings.push({
          ruleId: 'UT-STEGO-BIDI',
          severity: hasExplicitOverride ? 'critical' : 'high',
          channel: 'unicode-bidi',
          file,
          line: first.line,
          column: first.column,
          confidence: 0.95,
          message: `Detected ${hasExplicitOverride ? 'Trojan Source bidi override' : 'suspicious bidi control'}${unbalanced ? ' (unbalanced across line)' : ''}`,
          evidence: codes.length > 0 ? codes.join(', ') : 'Unbalanced Bidi control',
          remediation: RULES['UT-STEGO-BIDI'].remediation,
        });
      }
    }

    if (invisHits.length > 0) {
      const first = invisHits[0];
      const codes = Array.from(new Set(invisHits.map((h) => `U+${h.cp.toString(16).toUpperCase().padStart(4, '0')}`)));
      findings.push({
        ruleId: 'UT-STEGO-INVIS',
        severity: invisHits.length >= 3 ? 'high' : 'medium',
        channel: 'unicode-invisible',
        file,
        line: first.line,
        column: first.column,
        confidence: 0.9,
        message: `Detected ${invisHits.length} hidden zero-width / invisible character(s) on line`,
        evidence: codes.join(', '),
        remediation: RULES['UT-STEGO-INVIS'].remediation,
      });
    }

    lineStartIdx = lineEndIdx + 1;
  }

  // 4. Build normalized text (stripped of invisible smuggling + homoglyphs mapped per-token)
  let strippedText = '';
  for (const e of entries) {
    if (!strippedOffsets.has(e.offset)) {
      strippedText += text.slice(e.offset, e.offset + e.len);
    }
  }

  // Scan strippedText lines for mixed-script homoglyphs and normalize suspicious tokens
  const lines = strippedText.split(/\r?\n/);
  const normalizedLines: string[] = [];
  for (let lIdx = 0; lIdx < lines.length; lIdx++) {
    const rawLine = lines[lIdx];
    const normalizedLine = rawLine.replace(/[\p{L}\p{N}_-]+/gu, (token, offset: number) => {
      const { skeleton, replacedCount, hasAsciiLatin, hasNonAsciiConfusable } = toConfusableSkeleton(token);
      if (hasNonAsciiConfusable && replacedCount > 0) {
        const lowerSkeleton = skeleton.toLowerCase();
        const isMixedScript = hasAsciiLatin && hasNonAsciiConfusable;
        const isPureConfusableKeyword = !hasAsciiLatin && SENSITIVE_SKELETON_KEYWORDS.has(lowerSkeleton);
        if (isMixedScript || isPureConfusableKeyword) {
          findings.push({
            ruleId: 'UT-STEGO-HOMOGLYPH',
            severity: SENSITIVE_SKELETON_KEYWORDS.has(lowerSkeleton) ? 'high' : 'medium',
            channel: 'unicode-homoglyph',
            file,
            line: lIdx + 1,
            column: offset + 1,
            confidence: 0.92,
            message: `Detected ${isMixedScript ? 'mixed-script' : 'confusable'} homoglyph token "${token}" spoofing "${skeleton}"`,
            evidence: `${token} -> ${skeleton}`,
            decodedPayload: skeleton,
            remediation: RULES['UT-STEGO-HOMOGLYPH'].remediation,
          });
          return skeleton;
        }
      }
      return token;
    });
    normalizedLines.push(normalizedLine);
  }

  return {
    findings,
    decodedArtifacts,
    hiddenSegments,
    normalizedText: normalizedLines.join('\n'),
  };
}
