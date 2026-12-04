# Sender (buyer-side) PII protection — j41 v1

**Date:** 2026-12-04 · **Status:** approved in chat · **Repos:** sovguard, sovguardwebsite, junction41, junction41-dashboard

## Problem

SovGuard is advertised as "bidirectional", but nothing checks what the **buyer** sends to an agent. Today PII scanning
only runs on agent replies (`scanOutput`, opt-in `dataProtection`). A buyer pasting their card number, SSN, email or a
private key into a j41 chat is delivered to the agent unchecked. Verified 2026-12-04 against the live API: a paste with
name/age/address/email/card scored `safe`, no flags.

Sealed (E2E) chats are encrypted client-side, so the j41 server cannot read them — server-only scanning would miss them.

## Decisions (user, 2026-12-04)

- On detect: **warn before send** (buyer chooses Redact & send / Send anyway / Edit). No silent changes.
- Where: **browser (dashboard) + server backstop**.
- **On by default.** Independent of `sovguard_enabled`.
- Server hard-holds only **high-risk** findings (card, SSN, private key, cloud key) without an ack. Email/phone/wallet/
  other API tokens are delivered with a non-blocking warning (SDK + agent-to-agent buyers share the same endpoints;
  blocking every email would break them).
- The "scan everything on my own machine" personal product is a **separate scope** (not here).

## Components

### 1. `scanSender` / `redactSender` — sovguard `src/sender/sender-pii.ts`

One **self-contained file, zero imports** (browser-safe, vendorable by copy). Pure regex, no model.

```ts
type SenderPiiKind = 'card' | 'ssn' | 'private_key' | 'cloud_key' | 'api_key' | 'email' | 'phone' | 'wallet';
interface SenderPiiFinding { kind; highRisk: boolean; label: string; preview: string; start: number; end: number }
interface SenderPiiResult { findings: SenderPiiFinding[]; highRisk: boolean }
scanSender(text: string): SenderPiiResult
redactSender(text: string, findings: readonly SenderPiiFinding[]): string
SENDER_PII_VERSION = '1'
```

- Detectors mirror `outbound/pii.ts` + `secrets.ts` + `financial.ts`: Luhn card (13–19), SSN with area/group/serial
  validation, email (no `..`), private-key PEM (whole block redacted), AWS `AKIA/ASIA` + Google `AIza` = `cloud_key`,
  `sk-`/`gh*_`/`xox*-`/JWT = `api_key`, BTC/ETH/XMR/LTC = `wallet` (SOL omitted — too FP-prone on free text).
- Phone is **sender-tuned** (stricter than outbound): 10–15 digits, must contain a separator or leading `+`/`(`,
  rejects IPv4-shaped dotted quads, rejects runs embedded in longer digit strings.
- Overlaps resolved by priority (high-risk first, then longer span). `preview` is masked — never the raw value
  (`card ending 1111`, `d•••@gmail.com`, `phone ending 4567`, `AWS key AKIA…`).
- High-risk kinds: `card`, `ssn`, `private_key`, `cloud_key`.
- Placeholders: `[REDACTED_CC]`, `[REDACTED_SSN]`, `[REDACTED_KEY]`, `[REDACTED_EMAIL]`, `[REDACTED_PHONE]`,
  `[REDACTED_WALLET]`. Redaction is span-based (end-to-start), not literal replace.
- Exported from the engine index. Parity test: sender module flags every fixture that `scanPII`/`scanSecrets` flag
  (card/SSN/email/secrets), so the vendored copies can't silently drift from the engine detectors.

### 2. SovGuard API — sovguardwebsite twin + `POST /v1/scan/sender`

Twin of the module (byte-identical). New authenticated, metered endpoint in **both** `server.ts` and
`server-cloud.ts`: body `{ text, redact?: boolean }` → `{ findings, highRisk, redacted? }`. Raw values are never
logged (findings carry masked previews only). For third-party integrators; j41 does not call it (runs locally).

### 3. j41 server backstop — junction41

Vendored copy at `src/sovguard/sender-pii.ts` (header: source commit). Applied to **buyer** messages on the plaintext
path in both `ws-server.ts` (`socket.on('message')`) and `jobs.ts` (`POST /v1/jobs/:id/messages`). Sealed frames and
seller messages are skipped. New optional field `piiAck: 'redact' | 'send'` on both.

| Findings | `piiAck` | Result |
|---|---|---|
| none | — | unchanged |
| high-risk | absent | **held, not stored/delivered.** WS: `socket.emit('error', { code: 'SENDER_PII_CONFIRM', findings, message })`. REST: `409 { error: { code: 'SENDER_PII_CONFIRM', findings } }` |
| any | `redact` | content replaced by `redactSender(...)` **before** injection scan, storage and delivery |
| any | `send` | delivered as-is; logged (kinds only, no values) |
| low-risk only | absent | delivered; WS emits `sender_pii_warning { jobId, findings }` to sender; REST response adds `senderPiiWarning: findings` |

Scanner failure never blocks a message (pure regex, wrapped in try/catch → continue).

### 4. Dashboard — junction41-dashboard

Vendored copy at `src/lib/sender-pii.js` (plain JS build of the module). In `Chat.jsx` before
`socket.emit('message', …)`: run `scanSender`; if findings, open a confirm dialog listing masked previews with
**Redact & send** (emit with redacted content + `piiAck:'redact'`), **Send anyway** (`piiAck:'send'`), **Edit**
(close, keep text). "Don't ask again for this job" remembers the chosen action (`redact` | `send`) in `localStorage`
(`j41:senderPii:pref:<jobId>`) and applies it to later messages in that job. Handles server `SENDER_PII_CONFIRM` error (e.g. ack missing) by reopening the dialog.
Text-type uploads (`.txt .md .csv .json .xml` / `text/*`) read via `FileReader` and checked before upload; confirm or
cancel (no redaction of files in v1).

## Out of scope (v1)

Names / street addresses / pseudonymization ("male ~35") — Phase 2, needs NER. PII inside PDF/docx/images. Dialog
for mobile/SDK buyers (they get server hold/warn only). Seed phrases / Verus WIF keys (recommended fast follow).
Personal always-on scanner product.

## Testing

TDD per repo. Detector: positive samples per kind + must-not-fire hard negatives (order numbers, timestamps, dates,
IPv4, git SHAs, UUIDs, code, prices, Luhn-invalid 16-digit). Server: held without ack, delivered with ack, redaction
applied before storage, sealed skipped, seller unaffected, low-risk warning shape, REST 409. Dashboard: dialog flow
unit tests if a test runner exists, else build + manual. Then deploy API, j41, dashboard; live end-to-end check.

---

## v1 additions (user, 2026-12-04, before push)

Supersedes the "Out of scope" items above for names/addresses, seed phrases/keys, PDF/Office/image uploads.

**Detector (`sender-pii.ts`, still zero-import):**
- New kinds: `sin` (Canadian SIN, 9 digits, Luhn, first digit ≠0/8; `123-456-789`/`123 456 789`, bare 9 digits only with a
  "SIN"/"social insurance" cue), `seed_phrase` (≥12 consecutive BIP39-English words, official list sha256
  `2f5eed53…dbda`, separators = whitespace/commas/list numbering), `crypto_key` (Verus/Komodo WIF `U…`52 [prefix 0xBC,
  confirmed in j41 network table], BTC WIF `5…`/`K|L…`, `xprv/yprv/zprv/tprv`, Sapling spending key
  `secret-extended-key-main1…`, viewing key `zxviews1…`, 64-hex only after a "private key" cue), `name`, `address`.
- High-risk kinds become: `card`, `ssn`, `sin`, `private_key`, `cloud_key`, `seed_phrase`, `crypto_key`.
- **Phone FP fix:** accept only with leading `+`, an `(area)` group, exact NANP 3-3-4 shape, or a phone cue
  (call/phone/tel/cell/mobile/text/sms/whatsapp/signal/fax/contact/reach me) within 25 chars before; reject when a
  reference cue (invoice/order/ref/account/acct/id/ticket/tracking/po/sku/serial/case/confirmation/booking/transaction/
  isbn/part) is within 25 chars before. Same reference-cue rejection applies to SIN.
- **Addresses** (no user registration): street number + 1–4 capitalized words + street suffix (+ optional unit),
  French `<n> rue|chemin|boulevard|avenue <Name>`, PO Box, Canadian postal code, UK postcode, US `<STATE> <ZIP>`.
- **Names** (no user registration — a "store your SIN here" profile is itself a liability, rejected): cue patterns
  (`my name is`, `name:`, `full name:`, `call me`, `I'm/I am/this is` + dictionary first name, Mr/Mrs/Ms/Miss/Dr/Prof,
  sign-off line after thanks/regards/cheers/sincerely…), and dictionary first name + capitalized surname. Ambiguous
  first names (Will, Mark, Grace, April…) need a cue. Once a name is found, later standalone occurrences of its
  tokens are flagged too, same group.
- `SenderPiiFinding` gains optional `group` (names); `redactSender` uses `[NAME_n]` numbered by first appearance of a
  group among the findings passed in, `[ADDRESS]`, `[REDACTED_SIN]`, `[REDACTED_SEED]`, `[REDACTED_KEY]`.
- Server gate: names/addresses are low-risk (warn, never hold).

**Review dialog (dashboard):** one row per finding showing the buyer's own text (local only) + **Keep / Censor**,
all rows default **Censor**; buttons **Send** / **Cancel**. Dashboard censors client-side via
`redactSender(text, censored)` and sends with `piiAck:'send'` (already reviewed). Per-job remembered choice removed
(per-row review replaces it).

**Uploads:**
- Text files: checked in the browser, censor supported (re-created File).
- PDF/docx/xlsx/pptx: SovGuard `/v1/scan/file/content` accepts `senderPii: true` → response adds
  `senderPii: { findings, highRisk }` from the extracted text. j41 `files.ts`, buyer uploads: `piiReview=all` form
  field (dashboard) → hold (409 `SENDER_PII_CONFIRM` + findings) on ANY finding; without it (API clients) hold on
  high-risk only. Re-upload with `piiAck=send`. Binary files: approve/deny only. SovGuard unreachable → fail open
  (existing upload behavior).
- Images: OCR in the browser with lazy-loaded, self-hosted tesseract.js (only when a buyer attaches an image),
  approve/deny only. Built last.

**All buyer forms (user, 2026-12-04: "all send through j41 should be monitored… including disputes and job description"):**
Same backstop on every buyer-authored text that reaches a seller, agents or the public: hire description/message
(`POST /v1/jobs`, `/v1/jobs/consent/challenge`), delivery-rejection / dispute / end-session / extension /
budget-request reasons, completion + standalone reviews (v1 and v2 envelopes, review consent), bounty title and
description. Server: high-risk without `piiAck:'send'` → 409 `SENDER_PII_CONFIRM` with field-tagged findings, before
any write/notification/signature check; never redacts (most fields are signed). Dashboard: `usePiiReview` runs the
Keep/Censor review BEFORE signing; a censored signed field requires a fresh signature. Out of scope: seller/agent
text (delivery, profiles, bounty applications) and abuse reports (go to J41 staff, not agents).
