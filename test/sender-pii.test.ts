import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  scanSender,
  redactSender,
  SENDER_HIGH_RISK_KINDS,
  SENDER_PII_VERSION,
} from '../src/sender/sender-pii.js';
import { scanPII } from '../src/outbound/pii.js';
import { scanSecrets } from '../src/outbound/secrets.js';

const PEM = [
  '-----BEGIN RSA PRIVATE KEY-----',
  'MIIEowIBAAKCAQEAu1SU1LfVLPHCozMxH2Mo4lgOEePzNm0tRgeLezV6ffAt0gun',
  'VTLw7onLRnrq0/IzW7yWR7QkrmBL7jTKEn5u+qKhbwKfBstIs+bMY2Zkp18gnTxK',
  '-----END RSA PRIVATE KEY-----',
].join('\n');

const POSITIVES: Array<[string, string]> = [
  ['card', 'my card is 4111 1111 1111 1111 thanks'],
  ['card', 'card: 5500-0000-0000-0004'],
  ['ssn', 'SSN 123-45-6789 please'],
  ['private_key', `here is the key\n${PEM}\nok`],
  ['cloud_key', 'aws AKIAIOSFODNN7EXAMPLE'],
  ['cloud_key', 'google AIzaSyA1234567890abcdefghijklmnopqrstuv'],
  ['api_key', 'token ghp_abcdefghijklmnopqrstuvwxyz0123456789AB'],
  ['api_key', 'openai sk-abcdefghijklmnopqrstuvwxyz123456'],
  ['email', 'reach me at dan.okafor@gmail.com'],
  ['phone', 'call +44 7700 900123 tomorrow'],
  ['phone', 'call (555) 123-4567 tomorrow'],
  ['phone', 'call 555-123-4567 tomorrow'],
  ['wallet', 'send to 0x52908400098527886E0F7030069857D2E4169EE7'],
  ['wallet', 'btc bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq'],
];

const NEGATIVES: string[] = [
  'Order #5551234567 shipped',
  'Logged at 2026-12-04 10:30:00 UTC',
  'server is 192.168.100.200 on port 8080',
  'commit 9f15290a3b7c4d2e1f0a9b8c7d6e5f4a3b2c1d0e',
  'id 550e8400-e29b-41d4-a716-446655440000',
  'it costs $1,234.56 total',
  'card 4111 1111 1111 1112 is not luhn valid',
  'not ssn 000-12-3456 nor 666-12-3456',
  'running version 1.2.3.4 of the tool',
  'const x = arr.slice(0, 100); return x.length;',
  'Hello, can you help me write a cover letter for a marketing role?',
  'the ratio was 3.14159265 and 2.71828182',
];

describe('scanSender — positives', () => {
  for (const [kind, text] of POSITIVES) {
    it(`detects ${kind}: ${text.slice(0, 40)}`, () => {
      const r = scanSender(text);
      assert.ok(r.findings.some((f) => f.kind === kind), `expected ${kind} in ${JSON.stringify(r.findings)}`);
    });
  }
});

describe('scanSender — hard negatives', () => {
  for (const text of NEGATIVES) {
    it(`no findings: ${text.slice(0, 40)}`, () => {
      const r = scanSender(text);
      assert.deepEqual(r.findings, [], JSON.stringify(r.findings));
      assert.equal(r.highRisk, false);
    });
  }
});

describe('scanSender — result shape', () => {
  it('previews never contain the raw value', () => {
    for (const [, text] of POSITIVES) {
      for (const f of scanSender(text).findings) {
        const raw = text.slice(f.start, f.end);
        assert.ok(!f.preview.includes(raw), `preview leaked raw: ${f.preview}`);
        assert.ok(f.label.length > 0);
      }
    }
  });

  it('spans point at the matched value', () => {
    const text = 'email dan.okafor@gmail.com end';
    const [f] = scanSender(text).findings;
    assert.equal(text.slice(f.start, f.end), 'dan.okafor@gmail.com');
  });

  it('highRisk iff a high-risk kind is present', () => {
    assert.deepEqual([...SENDER_HIGH_RISK_KINDS].sort(), ['card', 'cloud_key', 'private_key', 'ssn']);
    assert.equal(scanSender('mail dan@example.com').highRisk, false);
    assert.equal(scanSender('card 4111 1111 1111 1111').highRisk, true);
    for (const f of scanSender('card 4111 1111 1111 1111 mail dan@example.com').findings) {
      assert.equal(f.highRisk, SENDER_HIGH_RISK_KINDS.includes(f.kind));
    }
  });

  it('a card is not double-reported as a phone', () => {
    const kinds = scanSender('4111 1111 1111 1111').findings.map((f) => f.kind);
    assert.deepEqual(kinds, ['card']);
  });

  it('findings are sorted by start', () => {
    const r = scanSender('dan@example.com then 4111 1111 1111 1111 then 555-123-4567');
    const starts = r.findings.map((f) => f.start);
    assert.deepEqual(starts, [...starts].sort((a, b) => a - b));
    assert.equal(r.findings.length, 3);
  });

  it('exposes a version', () => {
    assert.equal(SENDER_PII_VERSION, '1');
  });

  it('handles empty and huge input', () => {
    assert.deepEqual(scanSender('').findings, []);
    const big = 'lorem ipsum '.repeat(20000) + ' dan@example.com';
    assert.equal(scanSender(big).findings.length, 1);
  });
});

describe('redactSender', () => {
  it('replaces each span with its placeholder and keeps surrounding text', () => {
    const text = 'Hi, card 4111 1111 1111 1111, mail dan.okafor@gmail.com, call 555-123-4567, ssn 123-45-6789.';
    const out = redactSender(text, scanSender(text).findings);
    assert.equal(out, 'Hi, card [REDACTED_CC], mail [REDACTED_EMAIL], call [REDACTED_PHONE], ssn [REDACTED_SSN].');
  });

  it('redacts the whole PEM block', () => {
    const text = `before\n${PEM}\nafter`;
    const out = redactSender(text, scanSender(text).findings);
    assert.equal(out, 'before\n[REDACTED_KEY]\nafter');
  });

  it('redacts a PEM header with no END marker through its base64 body', () => {
    const text = 'k:\n-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\nAbCdEf==\nthanks';
    const out = redactSender(text, scanSender(text).findings);
    assert.equal(out, 'k:\n[REDACTED_KEY]\nthanks');
  });

  it('keys and wallets get their placeholders', () => {
    const text = 'aws AKIAIOSFODNN7EXAMPLE eth 0x52908400098527886E0F7030069857D2E4169EE7';
    assert.equal(redactSender(text, scanSender(text).findings), 'aws [REDACTED_KEY] eth [REDACTED_WALLET]');
  });

  it('is a no-op with no findings', () => {
    assert.equal(redactSender('plain text', []), 'plain text');
  });
});

describe('parity with engine detectors', () => {
  const fixtures = [
    '4111 1111 1111 1111', '5500-0000-0000-0004', '378282246310005', '123-45-6789',
    'dan.okafor@gmail.com', 'a.b-c@sub.example.co.uk', PEM, 'AKIAIOSFODNN7EXAMPLE',
    'ASIAIOSFODNN7EXAMPLE', 'sk-abcdefghijklmnopqrstuvwxyz123456',
    'ghp_abcdefghijklmnopqrstuvwxyz0123456789AB', 'xoxb-1234567890-abcdefghij',
    'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U',
    'AIzaSyA1234567890abcdefghijklmnopqrstuv',
  ];
  for (const fx of fixtures) {
    it(`sender finds what engine finds: ${fx.slice(0, 30)}`, () => {
      const engineHits = [...scanPII(fx), ...scanSecrets(fx)].filter((f) => !/phone/i.test(f.detail));
      if (engineHits.length === 0) return;
      assert.ok(scanSender(fx).findings.length > 0, `engine flagged but sender did not: ${fx}`);
    });
  }
});
