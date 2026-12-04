/**
 * Sender-side (buyer) PII detector — SovGuard sender-pii v1.
 *
 * Finds personal data a HUMAN SENDER is about to share (cards, SSNs, keys,
 * emails, phones, wallets) so the host can warn before the text leaves them.
 *
 * ZERO IMPORTS ON PURPOSE: this file is copied byte-identical into the API
 * repo, the j41 server and (transpiled) the j41 dashboard, and must run in a
 * browser. Detector shapes mirror src/outbound/{pii,secrets,financial}.ts —
 * test/sender-pii.test.ts has a parity check against those. Phone matching is
 * stricter than outbound (human free text has many digit runs).
 *
 * Previews are masked and never contain the raw value. Callers must never log
 * the raw matched text.
 */

export type SenderPiiKind =
  | 'card' | 'ssn' | 'private_key' | 'cloud_key' | 'api_key' | 'email' | 'phone' | 'wallet';

export interface SenderPiiFinding {
  kind: SenderPiiKind;
  highRisk: boolean;
  /** Human label, e.g. "Card number". */
  label: string;
  /** Masked description, e.g. "card ending 1111". Never the raw value. */
  preview: string;
  /** Span in the scanned text: text.slice(start, end) is the value. */
  start: number;
  end: number;
}

export interface SenderPiiResult {
  findings: SenderPiiFinding[];
  highRisk: boolean;
}

export const SENDER_PII_VERSION = '1';

export const SENDER_HIGH_RISK_KINDS: readonly SenderPiiKind[] = ['card', 'ssn', 'private_key', 'cloud_key'];

const LABELS: Record<SenderPiiKind, string> = {
  card: 'Card number',
  ssn: 'Social Security number',
  private_key: 'Private key',
  cloud_key: 'Cloud credential',
  api_key: 'API token',
  email: 'Email address',
  phone: 'Phone number',
  wallet: 'Crypto wallet address',
};

const PLACEHOLDERS: Record<SenderPiiKind, string> = {
  card: '[REDACTED_CC]',
  ssn: '[REDACTED_SSN]',
  private_key: '[REDACTED_KEY]',
  cloud_key: '[REDACTED_KEY]',
  api_key: '[REDACTED_KEY]',
  email: '[REDACTED_EMAIL]',
  phone: '[REDACTED_PHONE]',
  wallet: '[REDACTED_WALLET]',
};

// ── Patterns ────────────────────────────────────────────────────────────────

const PEM_KIND = '(?:RSA |EC |OPENSSH |DSA |PGP |ENCRYPTED )?PRIVATE KEY';
const PEM_BLOCK_RE = new RegExp(`-----BEGIN ${PEM_KIND}-----[\\s\\S]*?-----END ${PEM_KIND}-----`, 'g');
// Header without an END marker: swallow following base64 body lines.
const PEM_OPEN_RE = new RegExp(
  `-----BEGIN ${PEM_KIND}-----(?:\\r?\\n(?:[A-Za-z0-9+/]{16,}={0,2}|[A-Za-z0-9+/]*={1,2}))*`,
  'g',
);

const CARD_RE = /(?<![\d-])\d{4}[\s-]?\d{4}[\s-]?\d{4}[\s-]?\d{1,4}(?![\d-])/g;
const SSN_RE = /(?<![\d-])(\d{3})-(\d{2})-(\d{4})(?![\d-])/g;
const EMAIL_RE = /\b[A-Za-z0-9](?:[A-Za-z0-9._%+-]{0,62}[A-Za-z0-9])?@(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,}\b/g;
// Groups of digits joined by space/dot/dash, optional +CC and (area).
// Not glued to letters/digits/colons (times, IDs, longer digit runs).
const PHONE_RE = /(?<![\w+]|\d[\s.-])(?:\+\d{1,3}[\s.-]?)?(?:\(\d{1,4}\)[\s.-]?)?\d{1,5}(?:[\s.-]\d{2,6}){1,4}(?![\w:]|[\s.-]?\d)/g;
const IPV4_LIKE_RE = /^\d{1,3}(?:\.\d{1,3}){3}$/;

interface ShapeRule { re: RegExp; kind: SenderPiiKind; name: string; prefix: number }
const SECRET_RULES: ShapeRule[] = [
  { re: /\bAKIA[0-9A-Z]{16}\b/g, kind: 'cloud_key', name: 'AWS key', prefix: 4 },
  { re: /\bASIA[0-9A-Z]{16}\b/g, kind: 'cloud_key', name: 'AWS key', prefix: 4 },
  { re: /\bAIza[A-Za-z0-9_-]{35}\b/g, kind: 'cloud_key', name: 'Google API key', prefix: 4 },
  { re: /\bsk-[A-Za-z0-9]{20,}\b/g, kind: 'api_key', name: 'API key', prefix: 3 },
  { re: /\bgh[pousr]_[A-Za-z0-9]{36,}\b/g, kind: 'api_key', name: 'GitHub token', prefix: 4 },
  { re: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g, kind: 'api_key', name: 'Slack token', prefix: 4 },
  { re: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g, kind: 'api_key', name: 'JWT', prefix: 3 },
];

const WALLET_RULES: Array<{ re: RegExp; name: string; needsLetter?: boolean }> = [
  { re: /\bbc1[a-zA-HJ-NP-Z0-9]{25,87}\b/g, name: 'BTC' },
  { re: /\b[13][1-9A-HJ-NP-Za-km-z]{25,34}\b/g, name: 'BTC', needsLetter: true },
  { re: /\b0x[0-9a-fA-F]{40}\b/g, name: 'ETH' },
  { re: /\b[48][0-9A-Za-z]{94}\b/g, name: 'XMR' },
  { re: /\b[LM][1-9A-HJ-NP-Za-km-z]{25,34}\b/g, name: 'LTC', needsLetter: true },
];

// ── Helpers ─────────────────────────────────────────────────────────────────

function luhn(digits: string): boolean {
  let sum = 0;
  let alt = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let n = digits.charCodeAt(i) - 48;
    if (alt) { n *= 2; if (n > 9) n -= 9; }
    sum += n;
    alt = !alt;
  }
  return sum % 10 === 0;
}

function lastDigits(s: string, n: number): string {
  const d = s.replace(/\D/g, '');
  return d.slice(-n);
}

function maskEmail(email: string): string {
  const at = email.indexOf('@');
  return `${email[0]}•••${email.slice(at)}`;
}

function* matches(re: RegExp, text: string): Generator<RegExpExecArray> {
  const local = new RegExp(re.source, re.flags.includes('g') ? re.flags : re.flags + 'g');
  let m: RegExpExecArray | null;
  while ((m = local.exec(text)) !== null) {
    if (m[0].length === 0) { local.lastIndex++; continue; }
    yield m;
  }
}

function make(kind: SenderPiiKind, start: number, end: number, preview: string): SenderPiiFinding {
  return { kind, highRisk: SENDER_HIGH_RISK_KINDS.includes(kind), label: LABELS[kind], preview, start, end };
}

// ── Public API ──────────────────────────────────────────────────────────────

export function scanSender(text: string): SenderPiiResult {
  if (typeof text !== 'string' || text.length === 0) return { findings: [], highRisk: false };
  const raw: SenderPiiFinding[] = [];

  // Private keys: full blocks first, then headers without END.
  for (const m of matches(PEM_BLOCK_RE, text)) raw.push(make('private_key', m.index, m.index + m[0].length, 'private key block'));
  for (const m of matches(PEM_OPEN_RE, text)) raw.push(make('private_key', m.index, m.index + m[0].length, 'private key block'));

  for (const m of matches(CARD_RE, text)) {
    const digits = m[0].replace(/\D/g, '');
    if (digits.length >= 13 && digits.length <= 19 && luhn(digits)) {
      raw.push(make('card', m.index, m.index + m[0].length, `card ending ${digits.slice(-4)}`));
    }
  }

  for (const m of matches(SSN_RE, text)) {
    const area = parseInt(m[1], 10);
    if (area > 0 && area < 900 && area !== 666 && m[2] !== '00' && m[3] !== '0000') {
      raw.push(make('ssn', m.index, m.index + m[0].length, `SSN ending ${m[3]}`));
    }
  }

  for (const rule of SECRET_RULES) {
    for (const m of matches(rule.re, text)) {
      raw.push(make(rule.kind, m.index, m.index + m[0].length, `${rule.name} ${m[0].slice(0, rule.prefix)}…`));
    }
  }

  for (const m of matches(EMAIL_RE, text)) {
    if (m[0].includes('..')) continue;
    raw.push(make('email', m.index, m.index + m[0].length, maskEmail(m[0])));
  }

  for (const m of matches(PHONE_RE, text)) {
    const v = m[0];
    const digitCount = v.replace(/\D/g, '').length;
    if (digitCount < 10 || digitCount > 15) continue;
    if (IPV4_LIKE_RE.test(v)) continue;
    raw.push(make('phone', m.index, m.index + v.length, `phone ending ${lastDigits(v, 4)}`));
  }

  for (const rule of WALLET_RULES) {
    for (const m of matches(rule.re, text)) {
      if (rule.needsLetter && !/[A-Za-z]/.test(m[0].slice(1))) continue;
      const v = m[0];
      raw.push(make('wallet', m.index, m.index + v.length, `${rule.name} wallet ${v.slice(0, 4)}…${v.slice(-4)}`));
    }
  }

  // Resolve overlaps: high-risk first, then longer span, then earlier.
  raw.sort((a, b) =>
    Number(b.highRisk) - Number(a.highRisk) || (b.end - b.start) - (a.end - a.start) || a.start - b.start);
  const accepted: SenderPiiFinding[] = [];
  for (const f of raw) {
    if (accepted.some((g) => f.start < g.end && g.start < f.end)) continue;
    accepted.push(f);
  }
  accepted.sort((a, b) => a.start - b.start);

  return { findings: accepted, highRisk: accepted.some((f) => f.highRisk) };
}

export function redactSender(text: string, findings: readonly SenderPiiFinding[]): string {
  if (findings.length === 0) return text;
  const ordered = [...findings].sort((a, b) => b.start - a.start);
  let out = text;
  let limit = text.length;
  for (const f of ordered) {
    if (f.start < 0 || f.end > limit || f.start >= f.end) continue; // out of range or overlapping
    out = out.slice(0, f.start) + PLACEHOLDERS[f.kind] + out.slice(f.end);
    limit = f.start;
  }
  return out;
}
