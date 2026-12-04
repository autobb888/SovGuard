# Sender (buyer-side) PII Protection Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Warn buyers before their personal info (card, SSN, keys, email, phone, wallet) reaches a j41 agent, with a server hold on high-risk values.

**Architecture:** One zero-import detector file (`sender-pii.ts`) authored in the sovguard engine and copied byte-identical into
the API repo, the j41 server and the dashboard (JS). j41 gets a pure decision function (`decideSenderPii`) wired into both
buyer message paths; the dashboard runs the detector before `socket.emit('message')` and shows a confirm dialog.

**Tech Stack:** TypeScript (node:test in sovguard/sovguardwebsite, vitest in junction41), React 19 + Vite (dashboard, no test runner).

**Spec:** `docs/superpowers/specs/2026-12-04-sender-pii-protection-design.md`

## Global Constraints

- Node ≥ 20: `export PATH="$HOME/.local/node/bin:$PATH"` before any test run.
- Worktrees only: `/home/bigbox/code/<repo>.worktrees/sender-pii` on branch `feat/sender-pii-protection` off `origin/main`.
- `sender-pii.ts` has **zero imports**; previews never contain the raw value; never log raw matched values.
- High-risk kinds exactly: `card`, `ssn`, `private_key`, `cloud_key`.
- Ack field name: `piiAck: 'redact' | 'send'`. Error code: `SENDER_PII_CONFIRM`. Warning event: `sender_pii_warning`.
- Sealed frames and seller messages are never scanned by the sender gate. Gate errors never block a message.

---

### Task 1: Detector module (sovguard engine)

**Files:**
- Create: `src/sender/sender-pii.ts`
- Modify: `src/index.ts` (export)
- Test: `test/sender-pii.test.ts`

**Interfaces — Produces:**
```ts
export type SenderPiiKind = 'card'|'ssn'|'private_key'|'cloud_key'|'api_key'|'email'|'phone'|'wallet';
export interface SenderPiiFinding { kind: SenderPiiKind; highRisk: boolean; label: string; preview: string; start: number; end: number }
export interface SenderPiiResult { findings: SenderPiiFinding[]; highRisk: boolean }
export const SENDER_PII_VERSION: string;           // '1'
export const SENDER_HIGH_RISK_KINDS: readonly SenderPiiKind[];
export function scanSender(text: string): SenderPiiResult;
export function redactSender(text: string, findings: readonly SenderPiiFinding[]): string;
```

- [ ] Step 1: Write failing tests — one positive per kind (`4111 1111 1111 1111`, `123-45-6789`, PEM block, `AKIAIOSFODNN7EXAMPLE`,
  `AIza`+35, `ghp_`+36, `dan.okafor@gmail.com`, `+44 7700 900123`, `(555) 123-4567`, ETH `0x`+40 hex, `bc1q…`); hard negatives that
  must return zero findings (`Order #5551234567`, `2026-12-04 10:30:00`, `192.168.100.200`, git SHA, UUID, `$1,234.56`,
  Luhn-invalid `4111 1111 1111 1112`, SSN `000-12-3456`/`666-12-3456`, `version 1.2.3.4`); previews never contain the raw value;
  `highRisk` true iff a high-risk kind present; overlap → a card is not also reported as phone; `redactSender` replaces spans
  (`[REDACTED_CC]` etc.), redacts the whole PEM block, leaves surrounding text intact; parity: every card/SSN/email/secret fixture
  that `scanPII`/`scanSecrets` flag is also found by `scanSender`.
- [ ] Step 2: `node --import tsx --test test/sender-pii.test.ts` → FAIL (module missing).
- [ ] Step 3: Implement `src/sender/sender-pii.ts` per spec §1; add `export * from './sender/sender-pii.js'` to `src/index.ts`.
- [ ] Step 4: Re-run → PASS; `yarn test` + `npx tsc --noEmit` green.
- [ ] Step 5: Commit `feat(sender): scanSender/redactSender buyer-side PII detector`.

### Task 2: API twin + `POST /v1/scan/sender` (sovguardwebsite)

**Files:**
- Create: `src/sender/sender-pii.ts` (byte-identical copy of Task 1)
- Modify: `src/index.ts` export, `src/api/schemas.ts` (`ScanSenderBody`), `src/server.ts`, `src/server-cloud.ts` (route)
- Test: `test/sender-pii.test.ts` (copy of Task 1 test, imports adjusted) + `test/scan-sender-route.test.ts`

**Interfaces — Consumes:** Task 1 exports. **Produces:** `POST /v1/scan/sender` body `{ text: string (1..100000), redact?: boolean }` →
`200 { findings, highRisk, redacted? }`.

- [ ] Step 1: Copy module + detector test; write route test following the existing `/v1/scan/output` route test pattern
  (auth required → 401 without key; injection-free PII text → findings with masked previews; `redact:true` → `redacted` has placeholders).
- [ ] Step 2: Run → FAIL.
- [ ] Step 3: Add schema + route in both servers, after auth + metering like `/v1/scan/output`; do not log `text`.
- [ ] Step 4: `npm test` + `npx tsc --noEmit` green; `cmp` the two module copies.
- [ ] Step 5: Commit `feat(api): POST /v1/scan/sender (twin engine <sha>)`.

### Task 3: j41 server gate (junction41)

**Files:**
- Create: `src/sovguard/sender-pii.ts` (copy, header comment with sovguard source sha), `src/sovguard/sender-gate.ts`
- Modify: `src/chat/ws-server.ts` (`socket.on('message')` ~L388–560), `src/api/routes/jobs.ts` (`POST /v1/jobs/:id/messages` ~L3480–3600 + zod body)
- Test: `test/sovguard/sender-gate.test.ts`, `test/sovguard/sender-pii.test.ts` (copy)

**Interfaces — Produces:**
```ts
export type PiiAck = 'redact' | 'send';
export type SenderGateDecision =
  | { action: 'pass'; content: string }
  | { action: 'deliver'; content: string; warnFindings: SenderPiiFinding[] }   // low-risk, no ack
  | { action: 'hold'; findings: SenderPiiFinding[] };                          // high-risk, no ack
export function decideSenderPii(input: { content: string; isBuyer: boolean; sealed: boolean; piiAck?: unknown }): SenderGateDecision;
export function parsePiiAck(v: unknown): PiiAck | undefined;
```
Rules: not buyer or sealed → pass. No findings → pass. `piiAck==='redact'` → pass with `redactSender` content.
`piiAck==='send'` → pass unchanged. High-risk & no ack → hold. Low-risk only & no ack → deliver + warnFindings.
Any thrown error → pass unchanged.

- [ ] Step 1: Failing unit tests for every rule row above + invalid ack value treated as absent.
- [ ] Step 2: `npx vitest run test/sovguard/sender-gate.test.ts` → FAIL.
- [ ] Step 3: Implement gate. Wire WS: after `decideChatFrame` ok, before inbound `scan()`: hold → `socket.emit('error', { code:'SENDER_PII_CONFIRM', message:'This message contains personal information. Confirm or redact before sending.', jobId, findings })` and return; redact → use returned content for scan/insert/broadcast; deliver → emit `sender_pii_warning { jobId, findings }` to sender socket after insert. Wire REST identically: hold → `reply.code(409).send({ error: { code:'SENDER_PII_CONFIRM', message, findings } })`; deliver → add `senderPiiWarning` to response `data`. `isBuyer = senderVerusId === job.buyer_verus_id`. Log kinds only.
- [ ] Step 4: Targeted tests PASS; full `npx vitest run` shows no new failures vs baseline (7 pre-existing live-server failures); `npx tsc --noEmit` clean.
- [ ] Step 5: Commit `feat(chat): buyer-side sender PII gate (hold high-risk, warn low-risk)`.

### Task 4: Dashboard confirm dialog (junction41-dashboard)

**Files:**
- Create: `src/lib/sender-pii.js` (JS transpile of Task 1 module, header with source sha), `src/components/SenderPiiDialog.jsx`
- Modify: `src/components/Chat.jsx` (send at ~L420–430, upload at ~L440–470, socket `error` handler)

**Interfaces — Consumes:** `scanSender`, `redactSender` (JS); server `SENDER_PII_CONFIRM` error + `sender_pii_warning` event.

- [ ] Step 1: Add module + dialog component (props: `findings`, `onRedact`, `onSendAnyway`, `onEdit`, `onSkipForJob`), styled with existing CSS vars.
- [ ] Step 2: In send: if `localStorage['j41:senderPii:skip:'+jobId]` → emit with `piiAck:'send'` when findings exist; else if findings → open dialog, emit per choice (`redactSender` + `piiAck:'redact'` / `piiAck:'send'`); no findings → unchanged emit.
- [ ] Step 3: Socket `error` with `code==='SENDER_PII_CONFIRM'` → reopen dialog with the pending content. Upload: text-type file → `file.text()` → `scanSender` → dialog (Send anyway / Cancel only).
- [ ] Step 4: `npm run build` succeeds; `npx eslint` on touched files clean; manual check in `npm run dev` against local/staging API.
- [ ] Step 5: Commit `feat(chat): warn buyers before sending personal info`.

### Task 5: Ship

- [ ] Push all four branches; open PRs (or fast-forward main per user call).
- [ ] Deploy API (`docker compose build sovguard && up -d sovguard`, poll `/health`), j41 API, dashboard — **user confirms each prod deploy**.
- [ ] Live check: plaintext job chat as buyer — card → dialog; send without ack via REST → 409; email → warning; `/v1/scan/sender` returns masked findings.
