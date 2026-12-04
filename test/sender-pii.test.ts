import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  scanSender,
  redactSender,
  SENDER_PII_MAX_FINDINGS,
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
  ['phone', 'tel 06 12 34 56 78 after six'],
  ['sin', 'my SIN is 130 692 544'],
  ['sin', 'SIN: 271846396'],
  ['sin', 'social insurance number 130-692-544'],
  ['seed_phrase', 'my seed: abandon ability able about above absent absorb abstract absurd abuse access accident'],
  ['seed_phrase', '1. legal 2. winner 3. thank 4. year 5. wave 6. sausage 7. worth 8. useful 9. legal 10. winner 11. thank 12. yellow'],
  ['crypto_key', 'verus key UwFHQgUVEdkDDtmKkqUWagAhPEbjpsk3TYK1VxSVeKXjWCaTTxPA ok'],
  ['crypto_key', 'btc wif KwdMAjGmerYanjeui5SHS7JkmpZvVipYvB2LJGU1ZxJwYvP98617'],
  ['crypto_key', 'xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi'],
  ['crypto_key', 'secret-extended-key-main1qd6nqzqfqqqqpq9mm5cy3uq7vcgnfqp7y6ws2ew0tlvmqkd0u3ln9vlrkrmmg5jls5tdl6tvlpgtz7jpd7v5wqpkdt4ue6mx66fhvhehkm0ql6r09ds2uwnxnf59jr0q7qm6xhmszc59k4cqsfwrdv7rqr3dwwn79v0u8d8lp3j9rrd2lmmqxl7yrfqxlv0hecg2lwxhzzd0k4mwfpuggyqf9wgrjr3ak2qq54c2eqp3nvhdwpmjkyamfmt3xs6z2gdzr2gx3gc3e8vm3w'],
  ['crypto_key', 'viewing zxviews1qd6nqzqfqqqqpq9mm5cy3uq7vcgnfqp7y6ws2ew0tlvmqkd0u3ln9vlrkrmmg5jls5tdl6tvlpgtz7jpd7v5wqpkdt4ue6mx66fhvhehkm0ql6r09ds2uwnxnf59jr0q7qm6xhmszc59k4cqsfwrdv7rqr3dwwn79v0u8d8lp3j9rrd2lmmqxl7yrfqxlv0hecg2'],
  ['crypto_key', 'private key: 0x4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318'],
  ['name', 'Hi, my name is Daniel Okafor and I need help'],
  ['name', 'Daniel Okafor here, writing about the job'],
  ['name', 'Name: Priya Raman'],
  ['name', 'Please contact Mr. Thompson about it'],
  ['name', 'Thanks,\nDan Okafor'],
  ['name', "I'm Sarah, can you help"],
  ['address', 'I live at 14 Birch Lane, Leeds'],
  ['address', 'ship to 221B Baker Street please'],
  ['address', 'mail 1200 Rue Sainte-Catherine Ouest'],
  ['address', 'PO Box 4521 is my mailing'],
  ['address', 'postal code K1A 0B1 in Ottawa'],
  ['address', 'postcode LS1 4AB in Leeds'],
  ['address', 'Austin, TX 78701 area'],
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
  'invoice 2024-001234-56 due 2026-12-31',
  'Order #555-123-4567 has shipped',
  'ticket 1234 5678 90 was closed',
  'our office numbers 06 12 34 56 78 appear in the report',
  'part 123-456-782 is backordered',
  'Will you review the Mark Twain essay by Friday?',
  'I am Happy to help with the Python script',
  'Please read the abandon flag docs and the zoo module about it',
  'We met on Main Street near the park',
  'The function returns 42 Items Total',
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
    assert.deepEqual([...SENDER_HIGH_RISK_KINDS].sort(), ['card', 'cloud_key', 'crypto_key', 'private_key', 'seed_phrase', 'sin', 'ssn']);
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

describe('names, addresses, keys — extras', () => {
  it('later standalone mentions of a found name join its group', () => {
    const text = 'my name is Daniel Okafor. Later, Daniel said Okafor family is fine.';
    const names = scanSender(text).findings.filter((f) => f.kind === 'name');
    assert.equal(names.length, 3);
    assert.ok(names.every((f) => f.group === names[0].group));
  });

  it('numbers names by group and censors addresses/SIN/seed/keys', () => {
    const text = 'I am Daniel Okafor, wife Priya Raman. Daniel lives at 14 Birch Lane. SIN 130 692 544.';
    const out = redactSender(text, scanSender(text).findings);
    assert.equal(out, 'I am [NAME_1], wife [NAME_2]. [NAME_1] lives at [ADDRESS]. SIN [REDACTED_SIN].');
  });

  it('redacts only the findings passed in (per-row Keep/Censor)', () => {
    const text = 'my name is Daniel Okafor, card 4111 1111 1111 1111';
    const { findings } = scanSender(text);
    const censorOnlyCard = findings.filter((f) => f.kind === 'card');
    assert.equal(redactSender(text, censorOnlyCard), 'my name is Daniel Okafor, card [REDACTED_CC]');
  });

  it('seed phrase is one finding spanning the whole run and redacts to one placeholder', () => {
    const text = 'seed: abandon ability able about above absent absorb abstract absurd abuse access accident. thanks';
    const { findings } = scanSender(text);
    assert.equal(findings.length, 1);
    assert.equal(findings[0].kind, 'seed_phrase');
    assert.equal(redactSender(text, findings), 'seed: [REDACTED_SEED]. thanks');
  });

  it('11 BIP39 words is not a seed phrase', () => {
    const r = scanSender('abandon ability able about above absent absorb abstract absurd abuse access');
    assert.deepEqual(r.findings.filter((f) => f.kind === 'seed_phrase'), []);
  });

  it('SIN with bad checksum or leading 0/8 is ignored', () => {
    assert.deepEqual(scanSender('SIN 130 692 545').findings, []);
    assert.deepEqual(scanSender('SIN 046 454 286').findings, [], 'leading 0 is never issued');
    assert.deepEqual(scanSender('SIN 846 454 288').findings, [], 'leading 8 is a business number');
  });

  it('a bare 9-digit number without a SIN cue is not a SIN', () => {
    assert.deepEqual(scanSender('reference 130692544 attached').findings, []);
    assert.deepEqual(scanSender('we shipped 271846396 units').findings, []);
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

// ── Pre-push review fixes (2026-12-04) ──────────────────────────────────────

const kindsOf = (t: string) => scanSender(t).findings.map((f) => f.kind);
const HEX64 = 'a3f1'.repeat(16);
const SEED12 = 'abandon ability able about above absent absorb abstract absurd abuse access accident'.split(' ');

describe('review: no catastrophic backtracking (100KB adversarial input)', () => {
  const N = 100_000;
  const fill = (unit: string) => unit.repeat(Math.ceil(N / unit.length)).slice(0, N);
  const cases: Record<string, string> = {
    'hex key cue + whitespace run': 'secret key' + ' '.repeat(N),
    'hyphenated capitalized tokens': fill('Aa-'),
    'apostrophe tokens': fill("Aa'"),
    'JWT-shaped run without dots': fill('eyJaaaaaaaaaa-'),
    'Slack-shaped run': fill('xoxb-') + '----',
  };
  for (const [name, input] of Object.entries(cases)) {
    it(name, () => {
      const t = performance.now();
      scanSender(input);
      const ms = performance.now() - t;
      assert.ok(ms < 1000, `${name} took ${Math.round(ms)}ms`);
    });
  }
});

describe('review: names', () => {
  it('redacts non-ASCII names whole', () => {
    const t = 'my name is José García';
    assert.equal(redactSender(t, scanSender(t).findings), 'my name is [NAME_1]');
    const d = 'please ask Dr. Nguyễn';
    assert.equal(redactSender(d, scanSender(d).findings), 'please ask Dr. [NAME_1]');
  });
  it('a sign-off or "call me" first name joins the full name group', () => {
    const a = 'My name is John Smith.\nThanks,\nJohn';
    assert.equal(redactSender(a, scanSender(a).findings), 'My name is [NAME_1].\nThanks,\n[NAME_1]');
    const b = 'Name: Daniel Okafor\nCall me Daniel';
    assert.equal(redactSender(b, scanSender(b).findings), 'Name: [NAME_1]\nCall me [NAME_1]');
  });
});

describe('review: seed phrases in wallet-export formats', () => {
  it('JSON array', () => assert.deepEqual(kindsOf(JSON.stringify(SEED12)), ['seed_phrase']));
  it('quoted CSV', () => assert.deepEqual(kindsOf(SEED12.map((w) => `"${w}"`).join(',')), ['seed_phrase']));
  it('pipes, slashes and bullets', () => {
    assert.deepEqual(kindsOf(SEED12.join(' | ')), ['seed_phrase']);
    assert.deepEqual(kindsOf(SEED12.join(' / ')), ['seed_phrase']);
    assert.deepEqual(kindsOf(SEED12.map((w) => `• ${w}`).join('\n')), ['seed_phrase']);
  });
  it('column-aligned layout', () => {
    assert.deepEqual(kindsOf(SEED12.map((w, i) => `${String(i + 1).padStart(2)}.${' '.repeat(12 - w.length)}${w}`).join('   ')), ['seed_phrase']);
  });
});

describe('review: keys', () => {
  it('PGP private key block header', () => {
    assert.deepEqual(kindsOf('-----BEGIN PGP PRIVATE KEY BLOCK-----\n\nlQOYBF2xyzABCDEFGHIJKLMNOP\n'), ['private_key']);
  });
  it('hex private key after "privkey is" / "Private key (hex):"', () => {
    assert.deepEqual(kindsOf(`my privkey is ${HEX64}`), ['crypto_key']);
    assert.deepEqual(kindsOf(`Private key (hex): ${HEX64}`), ['crypto_key']);
  });
  it('Stripe secret key and AWS secret access key', () => {
    assert.deepEqual(kindsOf('stripe ' + ['sk', 'live', '51HxQ2bC3dE4fG5hI6jK7lM8n'].join('_')), ['api_key']);
    assert.deepEqual(kindsOf('aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY'), ['cloud_key']);
  });
});

describe('review: false positives', () => {
  it('spaced 9-digit amounts are not SINs without a cue', () => {
    assert.deepEqual(scanSender('paid 130 692 544 sats').findings, []);
    assert.deepEqual(kindsOf('my SIN is 130 692 544'), ['sin']);
    assert.deepEqual(kindsOf('social insurance number: 130-692-544'), ['sin']);
  });
  it('reference cue with "number is" between', () => {
    assert.deepEqual(scanSender('my order number is 453 201 5112').findings, []);
  });
  it('ambiguous US state codes need a city comma', () => {
    assert.deepEqual(scanSender('section IN 12345 of the manual').findings, []);
    assert.deepEqual(kindsOf('Indianapolis, IN 46204'), ['address']);
    assert.deepEqual(kindsOf('Austin TX 78701'), ['address']);
  });
});

describe('review: coverage + limits', () => {
  it('Amex 4-6-5 grouping', () => assert.deepEqual(kindsOf('card 3782 822463 10005 exp 04/29'), ['card']));
  it('caps findings and flags truncation', () => {
    const r = scanSender(Array.from({ length: 2000 }, (_, i) => `u${i}@example.com`).join(' '));
    assert.equal(r.findings.length, SENDER_PII_MAX_FINDINGS);
    assert.equal(r.truncated, true);
    assert.equal(scanSender('mail a@example.com').truncated, undefined);
  });
});
