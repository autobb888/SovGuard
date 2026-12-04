/**
 * SovGuard HTTP Server
 * Optional Fastify server exposing REST API for scanning, wrapping, and canary tokens.
 */

import Fastify, { type FastifyRequest, type FastifyReply } from 'fastify';
import rateLimit from '@fastify/rate-limit';
import { z } from 'zod';
import { timingSafeEqual, createHash, randomUUID } from 'crypto';
import { SovGuardEngine } from './index.js';
import { getDb } from './tenant/db.js';
import { scanPool, ScanPoolSaturatedError } from './scanner/scan-pool.js';
import { ScanBody, ScanFileBody, ScanFileContentBody, FILE_CONTENT_BODY_LIMIT, ScanOutputBody, ScanReportBody, WrapBody, CanaryCreateBody, CanaryCheckBody } from './schemas.js';
import { SessionScorer } from './scanner/session-scorer.js';
import { bumpClassification, handleWrapRoute } from './wrap-route.js';
import { resolveScanMode, scanModeResponseMeta } from './scanner/scan-mode.js';
import { recordScanLog } from './tenant/scan-log.js';
import { hashId } from './outbound/contamination.js';
import { resolveMode, annotateVerdict } from './verdict-annotation.js';
import { version } from './version.js';

const API_KEY = process.env.SOVGUARD_API_KEY;
if (!API_KEY) {
  console.error('SOVGUARD_API_KEY environment variable is required');
  process.exit(1);
}

/** Constant-time string comparison to prevent timing attacks (P1-SC-003) */
function safeCompare(a: string, b: string): boolean {
  const aBuf = createHash('sha256').update(a).digest();
  const bBuf = createHash('sha256').update(b).digest();
  return timingSafeEqual(aBuf, bBuf);
}

import { isLocalModelAvailable } from './scanner/classifier-local.js';
import { checkDetectionHealth, type DetectionHealth } from './scanner/model-health.js';

let detectionHealth: DetectionHealth | null = null; // set at startup; surfaced on /health

const engine = new SovGuardEngine({
  enableClassifier: !!process.env.LAKERA_API_KEY || isLocalModelAvailable(),
  lakeraApiKey: process.env.LAKERA_API_KEY,
  classifierMode: (process.env.SOVGUARD_CLASSIFIER_MODE as 'local' | 'lakera' | 'auto') || 'auto',
});

// C4: one process-wide scorer tracks rolling per-session scores for crescendo detection.
const sessionScorer = new SessionScorer();

// C5: enforce (block) vs monitor (observe-only) — pure response annotation, never changes the verdict.
const enforcementMode = resolveMode(process.env.SOVGUARD_MODE);

const app = Fastify({
  logger: true,
  bodyLimit: 131072,            // 128KB default; /v1/scan/file/content overrides with FILE_CONTENT_BODY_LIMIT
  connectionTimeout: 30_000,    // 30s to complete the TCP/HTTP handshake
  keepAliveTimeout: 72_000,     // 72s idle — above typical 60s proxy timeout
  requestTimeout: 30_000,       // 30s to receive a full request (slowloris guard); well above worst-case scan time
});

// ── Rate Limiting ────────────────────────────────────────────────

app.register(rateLimit, {
  max: 100,
  timeWindow: '1 minute',
});

// ── Authentication ───────────────────────────────────────────────

const REQUIRED_KEY: string = API_KEY; // narrowed: startup exits above when unset

function rejectUnlessAuthorized(req: FastifyRequest, reply: FastifyReply): boolean {
  const key = req.headers['x-api-key'] as string | undefined;
  if (!key || !safeCompare(key, REQUIRED_KEY)) {
    reply.status(401).send({ error: 'Unauthorized. Provide a valid API key via the X-API-Key header.' });
    return true;
  }
  return false;
}

app.addHook('preHandler', async (req, reply) => {
  if (req.method === 'GET' && req.url.startsWith('/health')) return;
  rejectUnlessAuthorized(req, reply);
});

// ── Routes ───────────────────────────────────────────────────────

app.post('/v1/scan', async (req) => {
  const body = ScanBody.parse(req.body);
  const resolved = resolveScanMode({ mode: body.mode, source: body.source });
  const modeMeta = scanModeResponseMeta(resolved);

  // Prefer scanContext when source or non-default mode needs routing/scrub.
  const useContext =
    body.source != null ||
    body.mode != null ||
    resolved.mode !== 'user_chat';

  let result;
  if (useContext) {
    const ctx = await engine.scanContext(body.text, {
      source: body.source,
      mode: body.mode ?? resolved.mode,
      jobCategory: body.jobCategory,
    });
    result = ctx.scan;
  } else {
    result = await engine.scan(body.text, { jobCategory: body.jobCategory });
  }

  if (body.sessionId) {
    const primary = result.flags[0]?.split(':')[0] as import('./types.js').AttackCategory | undefined;
    const esc = sessionScorer.record(body.sessionId, result.score, primary, body.text);
    const effective = esc.escalated ? bumpClassification(result) : result;
    const annotated = annotateVerdict(effective, enforcementMode);
    try {
      recordScanLog({
        direction: 'inbound',
        inputText: body.text,
        score: effective.score,
        classification: effective.classification,
        flags: effective.flags,
        layers: effective.layers,
        mode: resolved.mode,
        modeSource: resolved.modeSource,
      });
    } catch { /* best-effort */ }
    return {
      ...annotated,
      session: { escalated: esc.escalated, rollingSum: esc.rollingSum, windowSize: esc.windowSize },
      meta: modeMeta,
    };
  }
  const annotated = annotateVerdict(result, enforcementMode);
  try {
    recordScanLog({
      direction: 'inbound',
      inputText: body.text,
      score: result.score,
      classification: result.classification,
      flags: result.flags,
      layers: result.layers,
      mode: resolved.mode,
      modeSource: resolved.modeSource,
    });
  } catch { /* best-effort */ }
  return { ...annotated, meta: modeMeta };
});

app.post('/v1/scan/file', async (req) => {
  const body = ScanFileBody.parse(req.body);
  const result = engine.scanFile(body.filename, body.metadata);
  return result;
});

// Large-body route: authenticate in onRequest, BEFORE the (up to ~36MB) body is read and parsed,
// so unauthenticated callers can't make the server buffer it. preHandler re-checks as usual.
app.post('/v1/scan/file/content', {
  bodyLimit: FILE_CONTENT_BODY_LIMIT,
  onRequest: async (req, reply) => { rejectUnlessAuthorized(req, reply); },
}, async (req) => {
  const body = ScanFileContentBody.parse(req.body);
  const buffer = Buffer.from(body.content, 'base64');
  const result = engine.scanFileContent(buffer, body.mimeType, {
    maxExtractBytes: body.maxExtractBytes,
    chunkSize: body.chunkSize,
    context: body.context,
    senderPii: body.senderPii === true,
  });
  return result;
});

app.post('/v1/scan/output', async (req) => {
  const body = ScanOutputBody.parse(req.body);
  const context = {
    jobId: body.jobId,
    jobCategory: body.jobCategory,
    whitelistedAddresses: body.whitelistedAddresses
      ? new Set(body.whitelistedAddresses)
      : undefined,
    // C3: session canary — egress scanner flags exfiltration if the output leaks it.
    canaryToken: body.canaryToken,
    // C3: the contamination scanner keys fingerprints by OTHER job ids and matches on
    // hashed identifiers. Callers send a flat list of foreign identifiers, so bucket them
    // under one synthetic non-current job id and hash them the same way the scanner does.
    jobFingerprints: body.jobFingerprints && body.jobFingerprints.length > 0
      ? new Map([[`other:${randomUUID()}`, new Set(body.jobFingerprints.map((id) => hashId(id)))]])
      : undefined,
    dataProtection: body.dataProtection === true,
  };
  const result = await engine.scanOutput(body.text, context);
  return annotateVerdict(result, enforcementMode, 0.6);
});

app.post('/v1/wrap', async (req, reply) => {
  const body = WrapBody.parse(req.body);
  const result = await handleWrapRoute(engine, sessionScorer, body);
  if (result.statusCode) {
    return reply.status(result.statusCode).send({
      error: result.error,
      action: result.action,
      scan: result.scan,
      notify: result.notify,
    });
  }
  return {
    scan: result.scan,
    wrapped: result.wrapped,
    ...(result.action ? { action: result.action } : {}),
    ...(result.notify ? { notify: result.notify } : {}),
    ...(result.session ? { session: result.session } : {}),
    ...(result.canary ? { canary: result.canary } : {}),
    ...(result.meta ? { meta: result.meta } : {}),
  };
});

app.post('/v1/canary/create', {
  config: { rateLimit: { max: 20, timeWindow: '1 minute' } },
}, async (req) => {
  const body = CanaryCreateBody.parse(req.body);
  const canary = engine.createCanary(body.sessionId);
  return canary;
});

app.post('/v1/canary/check', async (req) => {
  const body = CanaryCheckBody.parse(req.body);
  const result = engine.checkCanary(body.text, body.sessionId);
  return result;
});

app.post('/v1/report', async (req) => {
  const body = ScanReportBody.parse(req.body);
  const id = randomUUID();
  const now = Date.now();
  getDb().prepare(`
    INSERT INTO scan_reports (id, tenant_id, key_prefix, content_hash, file_path, score, mime_type, workspace_uid, verdict, notes, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(id, 'self-hosted', null, body.content_hash, body.file_path ?? null, body.score, body.mime_type ?? null, body.workspace_uid ?? null, body.verdict, body.notes ?? null, now);
  return { id, status: 'received' };
});

app.get('/v1/stats', async () => {
  return engine.getStats();
});

app.get('/health', async () => {
  return {
    status: 'ok',
    version,
    mode: 'standalone',
    detection: detectionHealth
      ? {
          healthy: detectionHealth.healthy,
          classifierActive: detectionHealth.classifierActive,
          degraded: detectionHealth.degraded,
          ...(detectionHealth.reason ? { reason: detectionHealth.reason } : {}),
        }
      : { healthy: null },
  };
});

// ── Error handler ────────────────────────────────────────────────

app.setErrorHandler((error, req, reply) => {
  if (error instanceof ScanPoolSaturatedError) {
    // H3: scan pool saturated under overload — refuse the request, never a fake verdict.
    reply.status(503).send({ error: 'Scanner busy, please retry shortly.' });
  } else if (error instanceof z.ZodError) {
    reply.status(400).send({ error: 'Validation error', details: error.errors.map(e => ({ field: e.path.join('.'), message: e.message })) });
  } else if ((error as any).statusCode && (error as any).statusCode < 500) {
    reply.status((error as any).statusCode).send({ error: 'Request error' });
  } else {
    req.log.error(error);
    reply.status(500).send({ error: 'Internal server error' });
  }
});

// ── Start ────────────────────────────────────────────────────────

const PORT = parseInt(process.env.SOVGUARD_PORT || '3100', 10);
if (isNaN(PORT) || PORT < 1 || PORT > 65535) {
  console.error(`Invalid SOVGUARD_PORT: ${process.env.SOVGUARD_PORT}`);
  process.exit(1);
}
const HOST = process.env.SOVGUARD_HOST || '127.0.0.1';

// Verify the detection stack catches a known injection before serving. Regex-only
// (no ML classifier) catches ~40% and silently misses paraphrase/typo/multilingual/
// indirect attacks. SOVGUARD_REQUIRE_MODELS=1 refuses to serve in that state.
async function start(): Promise<void> {
  detectionHealth = await checkDetectionHealth((t) => engine.scan(t));
  const requireModels = process.env.SOVGUARD_REQUIRE_MODELS === '1' || process.env.SOVGUARD_REQUIRE_MODELS === 'true';
  if (!detectionHealth.healthy) {
    if (requireModels) {
      console.error(`[FATAL] Detection DEGRADED — ${detectionHealth.reason}. SOVGUARD_REQUIRE_MODELS is set; refusing to serve in degraded mode.`);
      process.exit(1);
    }
    console.warn(`[security] Detection DEGRADED — ${detectionHealth.reason}. Serving anyway (set SOVGUARD_REQUIRE_MODELS=1 to fail-closed); /health reports degraded.`);
  } else {
    console.log('[security] Detection self-check passed — ML classifier active, known injection flagged.');
  }

  app.listen({ port: PORT, host: HOST }, (err) => {
    if (err) {
      console.error(err);
      process.exit(1);
    }
    console.log(`SovGuard Engine listening on ${HOST}:${PORT}`);
  });
}

// Only auto-start (bind a port / attach signal handlers) when run as the entrypoint.
// Importing this module in tests must not listen or register process handlers.
const isEntrypoint = import.meta.url === `file://${process.argv[1]}`;
if (isEntrypoint) {
  start().catch((err) => {
    console.error('Startup failed:', err);
    process.exit(1);
  });
  process.on('SIGTERM', () => shutdown('SIGTERM'));
  process.on('SIGINT', () => shutdown('SIGINT'));
}

// ── Graceful Shutdown ────────────────────────────────────────────

async function shutdown(signal: string): Promise<void> {
  console.log(`\n${signal} received — shutting down gracefully...`);
  try {
    await app.close();
  } catch (err) {
    console.error('Error closing Fastify:', err);
  }
  try {
    sessionScorer.stopPruneTimer();   // C4: stop the crescendo scorer's prune timer
  } catch {
    // best effort
  }
  try {
    await scanPool.shutdown();   // H3: terminate scan workers
  } catch {
    // best effort
  }
  try {
    const { stopCleanup } = await import('./canary/tokens.js');
    stopCleanup();
  } catch {
    // best effort
  }
  try {
    const { closeDb } = await import('./tenant/db.js');
    closeDb();
  } catch {
    // best effort
  }
  console.log('Shutdown complete.');
  process.exit(0);
}

export default app;
