/**
 * SovGuard — Shared Zod Schemas for Request Validation
 * Used by server.ts (self-hosted) and integrations.
 */

import { z } from 'zod';

export const ScanModeEnum = z.enum([
  'user_chat',
  'untrusted_content',
  'security_research',
]);

export const SourceTrustEnum = z.enum([
  'user',
  'job_description',
  'workspace_file',
  'mcp_result',
  'api_response',
  'other_agent',
  'email',
  'web',
  'file',
]);

export const ScanBody = z.object({
  text: z.string().min(1).max(50000),
  /** Optional session id — enables multi-turn crescendo detection (C4). */
  sessionId: z.string().min(1).max(256).optional(),
  /** Optional job category — CODE_CATEGORIES suppress inbound code-content FPs so a
   *  code-review job's code isn't flagged as injection (injection patterns stay active). */
  jobCategory: z.string().min(1).max(256).optional(),
  /** DL-011c: provenance source — when mode omitted, drives ScanMode inference. */
  source: SourceTrustEnum.optional(),
  /** DL-011c: product scan mode (explicit wins over source). Default: user_chat. */
  mode: ScanModeEnum.optional(),
});

export const ScanFileBody = z.object({
  filename: z.string().min(1).max(1000),
  metadata: z.record(z.union([z.string().max(10000), z.number()]))
    .refine(obj => Object.keys(obj).length <= 50, { message: 'Maximum 50 metadata keys' })
    .optional(),
});

export const WrapBody = z.object({
  text: z.string().min(1).max(50000),
  role: z.string().min(1).max(256).optional(),
  jobId: z.string().min(1).max(256).optional(),
  sessionId: z.string().min(1).max(256).optional(),
  /** When set, /v1/wrap runs scanContext first (containment by source/policy). */
  source: SourceTrustEnum.optional(),
  policy: z.enum(['block', 'strip', 'quarantine']).optional(),
  /** DL-011c: product scan mode (explicit wins over source). Default: user_chat. */
  mode: ScanModeEnum.optional(),
});

export const CanaryCreateBody = z.object({ sessionId: z.string().min(1).max(256) });

export const CanaryCheckBody = z.object({
  text: z.string().min(1).max(50000),
  sessionId: z.string().max(256).optional(),
});

/**
 * Max base64 payload for /v1/scan/file/content: a 25MB file (j41's upload cap)
 * is ~33.4MB of base64. Only this route gets the large body limit.
 */
export const FILE_CONTENT_MAX_B64 = 36_000_000;
export const FILE_CONTENT_BODY_LIMIT = FILE_CONTENT_MAX_B64 + 64 * 1024;

export const ScanFileContentBody = z.object({
  /** Base64-encoded file content (route bodyLimit = FILE_CONTENT_BODY_LIMIT) */
  content: z.string().min(1).max(FILE_CONTENT_MAX_B64),
  /** Also report the uploader's own personal info found in the extracted text. */
  senderPii: z.boolean().optional(),
  /** MIME type of the file */
  mimeType: z.string().min(1).max(256),
  /** Optional scan options. max MUST equal HARD_MAX_EXTRACT in file/content-scanner.ts (H4) */
  maxExtractBytes: z.number().int().min(1).max(1_048_576).optional(),
  chunkSize: z.number().int().min(512).max(65_536).optional(),
  /** Optional execution-context hint for code-exec severity gating. */
  context: z.object({
    path: z.string().max(1024).optional(),
    executes_on_host: z.boolean().optional(),
    source: z.string().max(64).optional(),
  }).optional(),
});

export const ScanOutputBody = z.object({
  text: z.string().min(1).max(50000),
  jobId: z.string().min(1).max(256),
  jobCategory: z.string().min(1).max(256).optional(),
  whitelistedAddresses: z.array(z.string().max(256)).max(100).optional(),
  /** C3: session canary phrase — egress scanner flags exfiltration if the output leaks it. */
  canaryToken: z.string().min(1).max(256).optional(),
  /** C3: identifiers from OTHER jobs that must not appear in this output (cross-contamination). */
  jobFingerprints: z.array(z.string().max(512)).max(50).optional(),
  /** Opt-in data protection: run existing PII/secrets/financial scanners. Default off. */
  dataProtection: z.boolean().optional(),
});

export const ScanReportBody = z.object({
  file_path: z.string().min(1).max(1024).optional(),
  content_hash: z.string().min(1).max(128),
  score: z.number().min(0).max(1),
  mime_type: z.string().min(1).max(256).optional(),
  workspace_uid: z.string().min(1).max(256).optional(),
  verdict: z.enum(['false_positive', 'false_negative', 'confirmed']),
  notes: z.string().max(1000).optional(),
});
