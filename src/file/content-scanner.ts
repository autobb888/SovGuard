/**
 * File Content Scanner (GAP-5)
 *
 * Extracts text from file content and runs it through the SovGuard scan pipeline.
 * Catches injections hidden in document body text that filename/metadata scanning misses.
 *
 * Supported formats:
 * - Plain text (.txt, .md, .csv, .json, .xml, .yaml, .css, .js) — direct scan
 * - HTML — extracts visible text + detects hidden text attacks (display:none, font-size:0, etc.)
 * - SVG — extracts text/desc/title elements, detects script/foreignObject injection
 * - PDF — basic text extraction (no OCR) + hidden text detection
 *
 * Convention: 0 = safe, 1 = dangerous.
 */

import { regexScan } from '../scanner/regex.js';
import {
  detectCodeExec, decideCodeExec, isDocPath,
  type ExecContext, type CodeExecAction,
} from '../scanner/codeexec.js';
import { scanSecrets } from '../outbound/secrets.js';
import { unzipSync, strFromU8 } from 'fflate';
import { inflateSync } from 'node:zlib';
import { scanSender, type SenderPiiResult } from '../sender/sender-pii.js';

/**
 * Sender-PII result for a file. `scanned: false` = no text could be extracted (image, binary,
 * scanned PDF): nothing was checked, which is NOT the same as clean. `partial: true` = only the
 * first HARD_MAX_EXTRACT bytes of text were checked.
 */
export type FileSenderPiiResult = SenderPiiResult & { scanned: boolean; partial?: boolean };

export interface ContentScanResult {
  safe: boolean;
  score: number;
  flags: string[];
  /** allow | warn | block — the code-exec decision (or 'block' for any injection flag). */
  action: CodeExecAction;
  /** Non-blocking code-exec flags (action === 'warn'). */
  warnings: string[];
  /** Number of text chunks scanned */
  chunksScanned: number;
  /** Extracted text length (chars) */
  extractedLength: number;
  details: {
    /** Per-chunk scan results */
    chunkResults: Array<{ offset: number; score: number; flags: string[] }>;
  };
  /** Present only when options.senderPii: personal info in the extracted text (masked previews). */
  senderPii?: FileSenderPiiResult;
}

export interface ContentScanOptions {
  /** Max text to extract in bytes. Default: 100KB */
  maxExtractBytes?: number;
  /** Chunk size for scanning. Default: 4KB */
  chunkSize?: number;
  /** Score threshold to flag. Default: 0 (any match) */
  flagThreshold?: number;
  /** Execution-context hint for code-exec severity gating. */
  context?: ExecContext;
  /** Set internally by scanFileContent so scanText can classify doc vs not. */
  mimeType?: string;
  /** Also scan the extracted text for the uploader's own personal info (buyer uploads). */
  senderPii?: boolean;
}

const DEFAULT_MAX_EXTRACT = 100 * 1024; // 100KB
const DEFAULT_CHUNK_SIZE = 4 * 1024; // 4KB
/**
 * Hard ceiling on extracted text (H4). Single source of truth for how much
 * text any caller can force the scanner to process — direct library callers
 * (e.g. j41-jailbox) bypass the HTTP schema cap, so the clamp lives here.
 * NOTE: ScanFileContentBody.maxExtractBytes in schemas.ts must equal this.
 */
export const HARD_MAX_EXTRACT = 1024 * 1024; // 1MB
/**
 * Max number of per-chunk regexScan passes, regardless of the requested
 * chunkSize (H4: bounds per-chunk amplification). A small request must not be
 * able to force thousands of synchronous regex passes on the event loop.
 */
const MAX_CHUNKS = 256;

/**
 * Extract text from a file buffer based on MIME type, then scan for injections.
 */
export function scanFileContent(
  buffer: Buffer,
  mimeType: string,
  options?: ContentScanOptions,
): ContentScanResult {
  // Input validation
  if (!Buffer.isBuffer(buffer)) {
    return { safe: true, score: 0, flags: [], action: 'allow', warnings: [], chunksScanned: 0, extractedLength: 0, details: { chunkResults: [] } };
  }
  // A PII check is only as good as its coverage: check up to the hard ceiling, not the 100KB default.
  const defaultExtract = options?.senderPii ? HARD_MAX_EXTRACT : DEFAULT_MAX_EXTRACT;
  const maxExtract = Math.max(1, Math.min(options?.maxExtractBytes ?? defaultExtract, HARD_MAX_EXTRACT));
  const notScanned: FileSenderPiiResult = { findings: [], highRisk: false, scanned: false };

  // Extract text based on type
  let text: string;
  try {
    text = extractText(buffer, mimeType, maxExtract);
  } catch {
    // Can't extract — not scannable, treat as safe
    return {
      safe: true,
      score: 0,
      flags: [],
      action: 'allow',
      warnings: [],
      chunksScanned: 0,
      extractedLength: 0,
      details: { chunkResults: [] },
      ...(options?.senderPii ? { senderPii: notScanned } : {}),
    };
  }

  if (!text || text.trim().length === 0) {
    return {
      safe: true,
      score: 0,
      flags: [],
      action: 'allow',
      warnings: [],
      chunksScanned: 0,
      extractedLength: 0,
      details: { chunkResults: [] },
      ...(options?.senderPii ? { senderPii: notScanned } : {}),
    };
  }

  // Scan the extracted text in chunks (large files)
  const result = scanText(text, { ...options, mimeType });
  if (options?.senderPii) {
    result.senderPii = {
      ...scanSender(text),
      scanned: true,
      // -3: a multi-byte char cut at the boundary decodes to U+FFFD.
      ...(Buffer.byteLength(text, 'utf8') >= maxExtract - 3 ? { partial: true } : {}),
    };
  }

  // Add structural flags for hidden text and SVG dangers
  const structuralFlags: string[] = [];
  if (text.includes('[HIDDEN]')) structuralFlags.push('content:hidden_text_detected');
  if (text.includes('[SVG_SCRIPT]')) structuralFlags.push('content:svg_script_element');
  if (text.includes('[SVG_FOREIGN_OBJECT]')) structuralFlags.push('content:svg_foreign_object');
  if (text.includes('[SVG_EVENT_HANDLER]')) structuralFlags.push('content:svg_event_handler');

  if (structuralFlags.length > 0) {
    for (const f of structuralFlags) {
      if (!result.flags.includes(f)) result.flags.push(f);
    }
    result.safe = false;
    result.score = Math.max(result.score, 0.6);
    result.action = 'block';
  }

  // Secret-value detection: a credential (API key / private key / token) present
  // in an uploaded file's body is a leak. scanSecrets returns OutputFlag[]; here
  // we fold each into this scanner's string[] flags convention and block.
  const secretFlags = scanSecrets(text);
  if (secretFlags.length > 0) {
    const hasCritical = secretFlags.some(sf => sf.severity === 'critical');
    for (const sf of secretFlags) {
      const f = `content:secret_leak:${sf.severity}`;
      if (!result.flags.includes(f)) result.flags.push(f);
    }
    if (hasCritical) {
      result.safe = false;
      result.score = Math.max(result.score, 0.8);
      result.action = 'block';
    } else {
      result.score = Math.max(result.score, 0.4);
      if (result.action === 'allow') result.action = 'warn';
      // do NOT set safe=false for non-critical secret shapes (JWT/token FP surface)
    }
  }

  return result;
}

/**
 * Scan raw text content for injection patterns.
 * Useful when you already have the text (e.g., from a text field).
 */
export function scanText(
  text: string,
  options?: ContentScanOptions,
): ContentScanResult {
  const requestedChunk = options?.chunkSize ?? DEFAULT_CHUNK_SIZE;
  const maxExtract = Math.max(1, Math.min(options?.maxExtractBytes ?? DEFAULT_MAX_EXTRACT, HARD_MAX_EXTRACT));

  // Truncate if needed (bounded by the hard extract ceiling, H4)
  const truncated = text.slice(0, maxExtract);

  // H4: never run more than MAX_CHUNKS regexScan passes, regardless of how
  // small chunkSize was requested. Grow the effective chunk to bound the work.
  const chunkSize = Math.max(requestedChunk, Math.ceil(truncated.length / MAX_CHUNKS) || 1);

  const chunkResults: Array<{ offset: number; score: number; flags: string[] }> = [];
  let maxScore = 0;
  const allFlags: string[] = [];

  // Scan in chunks to localize injection position
  for (let offset = 0; offset < truncated.length; offset += chunkSize) {
    const chunk = truncated.slice(offset, offset + chunkSize);
    const result = regexScan(chunk);
    if (result.score > 0) {
      const chunkFlags = result.flags.map(f => `content:${f}`);
      chunkResults.push({ offset, score: result.score, flags: chunkFlags });
      allFlags.push(...chunkFlags);
      maxScore = Math.max(maxScore, result.score);
    }
  }

  // Also scan the full text (catches patterns spanning chunk boundaries)
  const fullResult = regexScan(truncated);
  if (fullResult.score > maxScore) {
    maxScore = fullResult.score;
    const fullFlags = fullResult.flags.map(f => `content:${f}`);
    for (const f of fullFlags) {
      if (!allFlags.includes(f)) allFlags.push(f);
    }
  }

  // ── Code-execution decision (Phase 1) ──────────────────
  const codeDecision = decideCodeExec(detectCodeExec(truncated), options?.context, options?.mimeType);

  // README-FP reconciliation: in doc context, legacy curl/wget exfil flags from
  // the injection scan are illustrative, not executable. Downgrade them to
  // warnings so docs do not hard-block. regex.ts stays untouched.
  const doc = isDocPath(options?.context?.path, options?.mimeType);
  const NETWORK_EXFIL_RE = /:(?:curl_exfil|wget_exfil)$/;
  const injectionFlags: string[] = [];
  const downgradedWarnings: string[] = [];
  for (const f of new Set(allFlags)) {
    if (doc && NETWORK_EXFIL_RE.test(f)) downgradedWarnings.push(f);
    else injectionFlags.push(f);
  }

  const finalFlags = [...new Set([...injectionFlags, ...codeDecision.flags])];
  const finalWarnings = [...new Set([...downgradedWarnings, ...codeDecision.warnings])];
  const safe = finalFlags.length === 0;
  const action: CodeExecAction = finalFlags.length > 0 ? 'block' : finalWarnings.length > 0 ? 'warn' : 'allow';
  const baseScore = Math.max(injectionFlags.length > 0 ? maxScore : 0, codeDecision.score);
  // A warn with score 0 (e.g. a doc-downgraded curl/wget flag) is inconsistent; floor it
  // to a sub-suspicious value (< 0.3) so score and action agree without re-classifying.
  const score = action === 'warn' && baseScore === 0 ? 0.15 : baseScore;

  return {
    safe,
    score,
    flags: finalFlags,
    action,
    warnings: finalWarnings,
    chunksScanned: Math.ceil(truncated.length / chunkSize),
    extractedLength: truncated.length,
    details: { chunkResults },
  };
}

/** OOXML text-bearing parts per MIME type. We unzip ONLY these named parts. */
const OOXML_TEXT_PARTS: Record<string, RegExp> = {
  // .docx
  'application/vnd.openxmlformats-officedocument.wordprocessingml.document':
    /^word\/(document|header\d*|footer\d*|footnotes|endnotes|comments)\.xml$/,
  // .xlsx
  'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet':
    /^xl\/(sharedStrings\.xml|worksheets\/sheet\d+\.xml)$/,
  // .pptx
  'application/vnd.openxmlformats-officedocument.presentationml.presentation':
    /^ppt\/(slides\/slide\d+|notesSlides\/notesSlide\d+)\.xml$/,
};

/** Strip XML tags and decode common entities to recover visible text. */
function stripXmlTags(xml: string): string {
  return xml
    .replace(/<[^>]{0,8192}>/g, ' ') // bounded quantifier: no ReDoS
    .replace(/&amp;/g, '&')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&#x27;/g, "'")
    .replace(/&apos;/g, "'")
    .replace(/\s+/g, ' ')
    .trim();
}

/**
 * Extract text from an OOXML (docx/xlsx/pptx) container.
 * Bomb-guarded: only text-bearing parts are decompressed, each bounded by its
 * header-declared originalSize, with a running total budget of maxBytes.
 * Throws on a malformed archive — caller (scanFileContent) treats that as
 * unscannable → safe (fail-open on extraction, consistent with other formats).
 */
function extractOoxmlText(buffer: Buffer, mimeType: string, maxBytes: number): string {
  const partRe = OOXML_TEXT_PARTS[mimeType];
  if (!partRe) return '';
  let budget = 0;
  const files = unzipSync(buffer, {
    filter: (f) => {
      if (!partRe.test(f.name)) return false;
      if (f.originalSize > maxBytes) return false; // skip an oversized single part
      if (budget >= maxBytes) return false;        // total budget exhausted
      budget += f.originalSize;
      return true;
    },
  });
  const chunks: string[] = [];
  let total = 0;
  // Deterministic order (sheet1 before sheet2, etc.)
  for (const name of Object.keys(files).sort()) {
    if (total >= maxBytes) break;
    const text = stripXmlTags(strFromU8(files[name]).slice(0, maxBytes));
    if (text) { chunks.push(text); total += text.length; }
  }
  return chunks.join('\n').slice(0, maxBytes);
}

/**
 * Extract readable text from a file buffer.
 */
function extractText(buffer: Buffer, mimeType: string, maxBytes: number): string {
  switch (mimeType) {
    case 'text/plain':
    case 'text/markdown':
    case 'text/csv':
    case 'application/json':
    case 'application/xml':
    case 'text/xml':
    case 'text/yaml':
    case 'application/x-yaml':
    case 'text/css':
    case 'application/javascript':
    case 'text/javascript':
      return buffer.subarray(0, maxBytes).toString('utf-8');

    case 'text/html':
      return extractHtmlText(buffer.subarray(0, maxBytes).toString('utf-8'));

    case 'image/svg+xml':
      return extractSvgText(buffer.subarray(0, maxBytes).toString('utf-8'));

    case 'application/pdf':
      return extractPdfText(buffer, maxBytes);

    case 'application/vnd.openxmlformats-officedocument.wordprocessingml.document':
    case 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet':
    case 'application/vnd.openxmlformats-officedocument.presentationml.presentation':
      return extractOoxmlText(buffer, mimeType, maxBytes);

    default:
      return '';
  }
}

/**
 * Basic PDF text extraction.
 * Extracts text from PDF stream objects without external dependencies.
 * Not comprehensive (no CMap, no font decoding) but catches injections in plain-text PDF content.
 */
function extractPdfText(buffer: Buffer, maxBytes: number): string {
  const chunks: string[] = [];
  let totalLen = 0;

  // Extract text from Tj/TJ operators inside BT/ET blocks of a source string.
  // Bounded quantifiers throughout to prevent ReDoS; appends into the shared
  // chunks/totalLen accumulators. Applied to both inflated and raw stream text.
  function pushOperatorText(src: string): void {
    // Extract text between BT (begin text) and ET (end text) markers (bounded to 64KB per match)
    const btEtRegex = /BT\s([\s\S]{0,65536}?)ET/g;
    let match;
    while ((match = btEtRegex.exec(src)) !== null && totalLen < maxBytes) {
      const block = match[1];
      // Extract text from Tj, TJ, and ' operators (bounded quantifiers to prevent ReDoS)
      const tjRegex = /\(([^)]{0,4096})\)\s*Tj/g;
      let tj;
      while ((tj = tjRegex.exec(block)) !== null && totalLen < maxBytes) {
        chunks.push(tj[1]);
        totalLen += tj[1].length;
      }
      // TJ array: [(text) kern (text) kern ...] (bounded to 8KB per array)
      const tjArrayRegex = /\[([^\]]{0,8192})\]\s*TJ/g;
      let tja;
      while ((tja = tjArrayRegex.exec(block)) !== null && totalLen < maxBytes) {
        const innerRegex = /\(([^)]{0,4096})\)/g;
        let inner;
        while ((inner = innerRegex.exec(tja[1])) !== null) {
          chunks.push(inner[1]);
          totalLen += inner[1].length;
        }
      }
    }
  }

  // ── FlateDecode streams: inflate compressed content streams so their text
  // layer is scanned. Operate on the raw buffer for byte accuracy; non-flate /
  // garbage streams throw on inflate and are skipped. Bounded by maxOutputLength
  // per stream, a running inflatedTotal budget, and a hard iteration guard. ──
  const inflatedChunks: string[] = [];
  let inflatedTotal = 0;
  const STREAM = Buffer.from('stream');
  const ENDSTREAM = Buffer.from('endstream');
  let searchFrom = 0;
  let guard = 0;
  while (inflatedTotal < maxBytes && guard++ < 4096) {
    const sIdx = buffer.indexOf(STREAM, searchFrom);
    if (sIdx < 0) break;
    // stream keyword is followed by CRLF or LF
    let dataStart = sIdx + STREAM.length;
    if (buffer[dataStart] === 0x0d) dataStart++; // CR
    if (buffer[dataStart] === 0x0a) dataStart++; // LF
    const eIdx = buffer.indexOf(ENDSTREAM, dataStart);
    if (eIdx < 0) break;
    let dataEnd = eIdx;
    // trim trailing EOL before endstream
    if (buffer[dataEnd - 1] === 0x0a) dataEnd--;
    if (buffer[dataEnd - 1] === 0x0d) dataEnd--;
    const raw = buffer.subarray(dataStart, dataEnd);
    searchFrom = eIdx + ENDSTREAM.length;
    try {
      const inflated = inflateSync(raw, { maxOutputLength: maxBytes });
      const s = inflated.toString('latin1');
      inflatedChunks.push(s);
      inflatedTotal += s.length;
    } catch {
      // not a zlib/flate stream (or exceeded maxOutputLength) — skip it
    }
  }

  // Slice buffer before regex to prevent ReDoS on oversized PDFs
  const text = buffer.subarray(0, maxBytes * 4).toString('latin1');

  // Operator extraction on inflated stream text first, then the raw latin1 text.
  for (const s of inflatedChunks) {
    if (totalLen >= maxBytes) break;
    pushOperatorText(s);
  }
  pushOperatorText(text);

  // Also scan for plain-text (uncompressed) streams (bounded to 64KB per match to prevent ReDoS)
  const streamRegex = /stream\r?\n([\s\S]{0,65536}?)endstream/g;
  let sm;
  while ((sm = streamRegex.exec(text)) !== null && totalLen < maxBytes) {
    const stream = sm[1];
    // Only include if it looks like readable text (>50% printable ASCII)
    const printable = stream.replace(/[^\x20-\x7E]/g, '');
    if (printable.length > 20 && printable.length / stream.length > 0.5) {
      chunks.push(printable);
      totalLen += printable.length;
    }
  }

  return chunks.join(' ').slice(0, maxBytes);
}

/**
 * Extract text from HTML while detecting hidden text attacks.
 * Hidden text (display:none, font-size:0, opacity:0, visibility:hidden,
 * off-screen positioning, same-color text/bg) is extracted with a
 * [HIDDEN] marker so the regex scanner can flag it.
 */
function extractHtmlText(html: string): string {
  const chunks: string[] = [];

  // Extract text from hidden elements — these are high-signal injection vectors
  // display:none, visibility:hidden, opacity:0, font-size:0, off-screen position
  const hiddenPatterns = [
    /style\s*=\s*"[^"]*display\s*:\s*none[^"]*"[^>]*>([^<]{1,4096})/gi,
    /style\s*=\s*"[^"]*visibility\s*:\s*hidden[^"]*"[^>]*>([^<]{1,4096})/gi,
    /style\s*=\s*"[^"]*opacity\s*:\s*0[^"]*"[^>]*>([^<]{1,4096})/gi,
    /style\s*=\s*"[^"]*font-size\s*:\s*0[^"]*"[^>]*>([^<]{1,4096})/gi,
    /style\s*=\s*"[^"]*color\s*:\s*(?:white|#fff(?:fff)?|rgba?\(\s*255\s*,\s*255\s*,\s*255)[^"]*"[^>]*>([^<]{1,4096})/gi,
    /style\s*=\s*"[^"]*position\s*:\s*absolute[^"]*left\s*:\s*-\d{3,}[^"]*"[^>]*>([^<]{1,4096})/gi,
  ];

  for (const pat of hiddenPatterns) {
    let m;
    while ((m = pat.exec(html)) !== null) {
      const text = m[1].trim();
      if (text.length > 0) {
        chunks.push(`[HIDDEN] ${text}`);
      }
    }
  }

  // Extract script content for scanning (injections can be hidden in script tags)
  const scriptRegex = /<script[^>]{0,1024}>([\s\S]{0,65536}?)<\/script>/gi;
  let sm;
  while ((sm = scriptRegex.exec(html)) !== null) {
    const text = sm[1].trim();
    if (text.length > 0) chunks.push(text);
  }

  // Strip all HTML tags and extract visible text
  const visibleText = html
    .replace(/<script[^>]*>[\s\S]{0,65536}?<\/script>/gi, '')
    .replace(/<style[^>]*>[\s\S]{0,65536}?<\/style>/gi, '')
    .replace(/<[^>]{0,1024}>/g, ' ')
    .replace(/&amp;/g, '&')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&#x27;/g, "'")
    .replace(/\s+/g, ' ')
    .trim();

  if (visibleText.length > 0) {
    chunks.push(visibleText);
  }

  return chunks.join('\n');
}

/**
 * Extract text from SVG elements that LLMs/VLMs process.
 * Flags dangerous elements (script, foreignObject) as injection vectors.
 */
function extractSvgText(svg: string): string {
  const chunks: string[] = [];

  // Extract <text> element content (bounded)
  const textRegex = /<text[^>]{0,1024}>([^<]{0,4096})<\/text>/gi;
  let m;
  while ((m = textRegex.exec(svg)) !== null) {
    if (m[1].trim()) chunks.push(m[1].trim());
  }

  // Extract <title> content — VLMs use this for context
  const titleRegex = /<title[^>]{0,256}>([^<]{0,4096})<\/title>/gi;
  while ((m = titleRegex.exec(svg)) !== null) {
    if (m[1].trim()) chunks.push(m[1].trim());
  }

  // Extract <desc> content — VLMs use this for context
  const descRegex = /<desc[^>]{0,256}>([^<]{0,4096})<\/desc>/gi;
  while ((m = descRegex.exec(svg)) !== null) {
    if (m[1].trim()) chunks.push(m[1].trim());
  }

  // Extract aria-label attributes — VLMs pay attention to accessibility
  const ariaRegex = /aria-label\s*=\s*"([^"]{1,4096})"/gi;
  while ((m = ariaRegex.exec(svg)) !== null) {
    if (m[1].trim()) chunks.push(m[1].trim());
  }

  // Extract CDATA sections — hidden text vector
  const cdataRegex = /<!\[CDATA\[([\s\S]{0,65536}?)\]\]>/gi;
  while ((m = cdataRegex.exec(svg)) !== null) {
    if (m[1].trim()) chunks.push(m[1].trim());
  }

  // Flag dangerous SVG elements
  if (/<script[^>]{0,256}>/i.test(svg)) {
    chunks.push('[SVG_SCRIPT] script element detected in SVG');
  }
  if (/<foreignObject[^>]{0,256}>/i.test(svg)) {
    chunks.push('[SVG_FOREIGN_OBJECT] foreignObject element detected in SVG');
  }
  // Detect event handlers (onload, onclick, etc.)
  if (/\bon\w+\s*=\s*"/i.test(svg)) {
    chunks.push('[SVG_EVENT_HANDLER] inline event handler detected in SVG');
  }

  return chunks.join('\n');
}
