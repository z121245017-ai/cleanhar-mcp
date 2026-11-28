/**
 * cleanhar-mcp — Model Context Protocol (MCP) Stdio Server
 * Zero external dependencies, dual NDJSON + Content-Length framing, non-root Docker ready.
 */

import {
  generateForensicMarkdownReport,
  inspectJwtSafe,
  sanitizeCapture,
} from './engine.mjs';

export const SERVER_VERSION = '1.0.0';

export const SERVER_INSTRUCTIONS =
  'CleanHAR MCP server for deterministic, offline sanitization and forensics of HTTP Archive (.har 1.2) files, browser DevTools Copy-as-cURL dumps, raw HTTP traces, .env/DSN strings, and JWT tokens. Replaces sensitive tokens with correlation-preserving HMAC-SHA256 tags ([JWT#1_9f4c · EXPIRED] vs [JWT#2_3a81 · exp:+15m]) so AI agents can diagnose auth race conditions, 4xx/5xx/CORS errors, and latency bottlenecks with 0% raw secret exposure.';

export const TOOLS = [
  {
    name: 'sanitize_har_archive',
    description:
      'Scrub a browser HTTP Archive (HAR 1.2 JSON or single HAR request entry) with correlation-preserving HMAC-SHA256 token tags (e.g. [JWT#1_9f4c · alg:HS256 · EXPIRED -10m] vs [JWT#2_3a81 · alg:HS256 · exp:+15m]) across headers, cookies, query strings, JSON/form bodies, and Base64 responses so AI agents can debug auth race conditions with 0% secret exposure.',
    annotations: {
      title: 'Sanitize HAR 1.2 Archive with Correlation Tags',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: 'object',
      required: ['harJson'],
      properties: {
        harJson: {
          type: 'string',
          minLength: 2,
          description: 'Raw HAR 1.2 JSON string (containing log.entries or a single HAR entry object) to scrub locally.',
        },
        scrubEmail: {
          type: 'boolean',
          default: true,
          description: 'When true (default), scrubs email addresses into correlated [EMAIL#N_hash] tags.',
        },
        scrubPhone: {
          type: 'boolean',
          default: true,
          description: 'When true (default), scrubs phone numbers into correlated [PHONE#N_hash] tags.',
        },
        scrubIpv4: {
          type: 'boolean',
          default: true,
          description: 'When true (default), scrubs IPv4 addresses into correlated [IPV4#N_hash] tags.',
        },
        slowThresholdMs: {
          type: 'number',
          default: 1000,
          description: 'Latency threshold in milliseconds used to flag SLOW_REQUEST waterfall entries.',
        },
        sessionSalt: {
          type: 'string',
          description: 'Optional deterministic salt string to align HMAC-SHA256 correlation hashes across multiple HAR captures.',
        },
        referenceTimeIso: {
          type: 'string',
          description: 'Optional ISO-8601 timestamp override used when evaluating JWT expiration deltas.',
        },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'sanitize_curl_and_http_dump',
    description:
      'Scrub browser DevTools "Copy as cURL" commands (including multi-line continuations and ANSI-C $\'...\' quotes), raw HTTP/1.1 request dumps, and .env or database DSN strings into safe, shareable repro commands with correlation-preserving token tags.',
    annotations: {
      title: 'Sanitize DevTools cURL, Raw HTTP & .env Dumps',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: 'object',
      required: ['rawInput'],
      properties: {
        rawInput: {
          type: 'string',
          minLength: 1,
          description: 'Raw DevTools Copy-as-cURL command, HTTP request/response dump, or .env / DSN text to scrub.',
        },
        scrubEmail: {
          type: 'boolean',
          default: true,
          description: 'Scrub inline email addresses into correlated [EMAIL#N_hash] tags.',
        },
        scrubPhone: {
          type: 'boolean',
          default: true,
          description: 'Scrub inline phone numbers into correlated [PHONE#N_hash] tags.',
        },
        scrubIpv4: {
          type: 'boolean',
          default: true,
          description: 'Scrub inline IPv4 addresses into correlated [IPV4#N_hash] tags.',
        },
        customRegexPattern: {
          type: 'string',
          description: 'Optional custom regular expression pattern to redact organization-specific internal tokens.',
        },
        sessionSalt: {
          type: 'string',
          description: 'Optional deterministic salt string for reproducible HMAC-SHA256 correlation tags.',
        },
        referenceTimeIso: {
          type: 'string',
          description: 'Optional ISO-8601 timestamp used to evaluate JWT exp/nbf deltas inside headers or payloads.',
        },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'diagnose_har_failures',
    description:
      'Analyze an HTTP Archive (HAR 1.2 JSON) to extract 4xx/5xx errors, CORS/network blocks, expired-JWT auth race conditions, slow requests, and P50/P95/max waterfall latencies, returning structured diagnostics and a sanitized GitHub/Jira Markdown incident summary.',
    annotations: {
      title: 'Diagnose HAR 4xx/5xx/CORS/JWT Failures & Latency',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: 'object',
      required: ['harJson'],
      properties: {
        harJson: {
          type: 'string',
          minLength: 2,
          description: 'Raw HAR 1.2 JSON string to scrub and diagnose for failing or slow requests.',
        },
        slowThresholdMs: {
          type: 'number',
          default: 1000,
          description: 'Duration threshold in milliseconds above which requests are flagged as SLOW_REQUEST.',
        },
        reportLanguage: {
          type: 'string',
          enum: ['en', 'zh'],
          default: 'en',
          description: 'Output language ("en" or "zh") for the generated GitHub/Jira Markdown incident report.',
        },
        reportTitle: {
          type: 'string',
          description: 'Optional custom Markdown heading for the incident summary.',
        },
        sessionSalt: {
          type: 'string',
          description: 'Optional deterministic salt string for HMAC-SHA256 correlation tags.',
        },
        referenceTimeIso: {
          type: 'string',
          description: 'Optional ISO-8601 timestamp override for JWT expiration checks.',
        },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'inspect_jwt_metadata_safe',
    description:
      'Safely decode a JWT or Authorization Bearer header to inspect header alg, sanitized issuer domain (iss), claim count, and clock-skew/expiry status (exp, iat, nbf) without returning raw sub, PII claims, or signature bytes.',
    annotations: {
      title: 'Inspect JWT Header & Expiry Metadata Safely',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: 'object',
      required: ['tokenOrHeader'],
      properties: {
        tokenOrHeader: {
          type: 'string',
          minLength: 10,
          description: 'Raw JWT string (eyJ...) or full Authorization: Bearer <jwt> header value to inspect safely.',
        },
        referenceTimeIso: {
          type: 'string',
          description: 'Optional ISO-8601 timestamp against which exp, nbf, and iat deltas are evaluated.',
        },
        clockSkewToleranceSec: {
          type: 'number',
          default: 5,
          description: 'Allowed clock-skew tolerance in seconds when checking exp and nbf boundaries (default: 5).',
        },
      },
      additionalProperties: false,
    },
  },
];

export const PROMPTS = [
  {
    name: 'debug-auth-race-from-har',
    description:
      'Scrub a HAR 1.2 capture with correlation-preserving JWT tags and diagnose 401/403 token-refresh race conditions or CORS failures.',
    arguments: [
      {
        name: 'harJson',
        description: 'Raw HAR 1.2 JSON string captured from browser DevTools.',
        required: true,
      },
    ],
  },
  {
    name: 'prepare-safe-bug-repro',
    description:
      'Sanitize a DevTools Copy-as-cURL command or raw HTTP trace into a zero-secret reproducible bug report.',
    arguments: [
      {
        name: 'rawInput',
        description: 'Raw cURL command, HTTP request dump, or .env snippet.',
        required: true,
      },
    ],
  },
];

export const RESOURCES = [
  {
    uri: 'cleanhar://guides/correlation-preserving-redaction',
    name: 'Correlation-Preserving HMAC-SHA256 Redaction Specification',
    description:
      'Explains how CleanHAR replaces JWTs, Bearer tokens, Cookies, and PII with deterministic session-salted correlation tags while preserving auth race-conditionforensics.',
    mimeType: 'text/markdown',
  },
  {
    uri: 'cleanhar://guides/github-action-pr-gate',
    name: 'GitHub Action PR HAR & Secret Leak Gate Setup',
    description:
      'Copy-paste .github/workflows YAML for blocking unredacted .har, cURL, and Bearer secrets in pull requests via z121245017-ai/cleanhar-mcp@v1.',
    mimeType: 'text/markdown',
  },
];

const RESOURCE_CONTENTS = {
  'cleanhar://guides/correlation-preserving-redaction': [
    '# Correlation-Preserving HMAC-SHA256 Redaction',
    '',
    '1. **Why Plain `[REDACTED]` Breaks Auth Debugging**: Replacing every token with `[REDACTED]` hides whether Request #4 resent stale Token A after Request #3 already issued rotated Token B.',
    '2. **Ephemeral Salted Tags**: CleanHAR hashes `(category, rawSecret)` with an ephemeral 128-bit session salt via HMAC-SHA256, emitting `[JWT#1_9f4c · alg:HS256 · EXPIRED -10m]` vs `[JWT#2_3a81 · alg:HS256 · exp:+15m]`.',
    '3. **Zero Raw Secret Retention**: Raw `sub`, email/phone claims, cookie values, passwords, and JWT signature bytes are never emitted in tool responses.',
  ].join('\n'),
  'cleanhar://guides/github-action-pr-gate': [
    '# GitHub Action Setup (`z121245017-ai/cleanhar-mcp@v1`)',
    '',
    '```yaml',
    'name: CleanHAR Secret & HAR Leak Gate',
    'on: [pull_request, push]',
    'jobs:',
    '  har-leak-gate:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - uses: actions/checkout@v4',
    '      - uses: z121245017-ai/cleanhar-mcp@v1',
    '        with:',
    "          paths: '.'",
    "          fail-on-secrets: 'true'",
    '```',
  ].join('\n'),
};

function parseReferenceTimeMs(isoStr) {
  if (typeof isoStr !== 'string' || !isoStr.trim()) return undefined;
  const ms = Date.parse(isoStr.trim());
  if (!Number.isFinite(ms)) {
    throw new Error(`Invalid referenceTimeIso "${isoStr}" (expected ISO-8601 timestamp).`);
  }
  return ms;
}

export async function executeTool(toolName, args = {}) {
  if (toolName === 'sanitize_har_archive') {
    if (typeof args.harJson !== 'string' || !args.harJson.trim()) {
      throw new Error('sanitize_har_archive requires a non-empty "harJson" string.');
    }
    const scan = sanitizeCapture(args.harJson, {
      forceHar: true,
      salt: args.sessionSalt,
      slowThresholdMs: args.slowThresholdMs,
      referenceTimeMs: parseReferenceTimeMs(args.referenceTimeIso),
      scrubPii: {
        email: args.scrubEmail !== false,
        phone: args.scrubPhone !== false,
        ipv4: args.scrubIpv4 !== false,
      },
    });
    return {
      sanitizedHarJson: scan.sanitizedText,
      sessionFingerprint: scan.vault.sessionFingerprint,
      summary: {
        totalEntries: scan.forensics.totalEntries,
        failingCount: scan.forensics.failingCount,
        uniqueSecrets: scan.vault.uniqueSecrets,
        totalScrubbed: scan.vault.totalScrubbed,
        expiredJwtUses: scan.vault.expiredJwtUses,
        tokenRotationDetected: scan.vault.tokenRotationDetected,
      },
      entities: scan.vault.entities,
      anomalies: scan.vault.anomalies,
      reproducibleCurl: scan.reproducibleCurl,
    };
  }

  if (toolName === 'sanitize_curl_and_http_dump') {
    if (typeof args.rawInput !== 'string' || !args.rawInput.trim()) {
      throw new Error('sanitize_curl_and_http_dump requires a non-empty "rawInput" string.');
    }
    const scan = sanitizeCapture(args.rawInput, {
      salt: args.sessionSalt,
      customPattern: args.customRegexPattern,
      referenceTimeMs: parseReferenceTimeMs(args.referenceTimeIso),
      scrubPii: {
        email: args.scrubEmail !== false,
        phone: args.scrubPhone !== false,
        ipv4: args.scrubIpv4 !== false,
      },
    });
    return {
      detectedFormat: scan.kind,
      sanitizedOutput: scan.sanitizedText,
      reproducibleCurl: scan.reproducibleCurl,
      sessionFingerprint: scan.vault.sessionFingerprint,
      uniqueSecrets: scan.vault.uniqueSecrets,
      totalScrubbed: scan.vault.totalScrubbed,
      tokenRotationDetected: scan.vault.tokenRotationDetected,
      entities: scan.vault.entities,
      anomalies: scan.vault.anomalies,
    };
  }

  if (toolName === 'diagnose_har_failures') {
    if (typeof args.harJson !== 'string' || !args.harJson.trim()) {
      throw new Error('diagnose_har_failures requires a non-empty "harJson" string.');
    }
    const scan = sanitizeCapture(args.harJson, {
      forceHar: true,
      salt: args.sessionSalt,
      slowThresholdMs: args.slowThresholdMs,
      referenceTimeMs: parseReferenceTimeMs(args.referenceTimeIso),
    });
    const flaggedRequests = scan.entriesSummary.filter((e) => e.flags.length > 0);
    const primarySuspect =
      scan.entriesSummary.find((e) => e.index === scan.forensics.primarySuspectIndex) || null;
    const markdownReport = generateForensicMarkdownReport(scan, {
      lang: args.reportLanguage === 'zh' ? 'zh' : 'en',
      title: args.reportTitle || '',
    });
    return {
      sessionFingerprint: scan.vault.sessionFingerprint,
      forensics: scan.forensics,
      tokenRotationDetected: scan.vault.tokenRotationDetected,
      anomalies: scan.vault.anomalies,
      primarySuspect,
      flaggedRequests,
      reproducibleCurl: scan.reproducibleCurl,
      markdownReport,
    };
  }

  if (toolName === 'inspect_jwt_metadata_safe') {
    if (typeof args.tokenOrHeader !== 'string' || !args.tokenOrHeader.trim()) {
      throw new Error('inspect_jwt_metadata_safe requires a non-empty "tokenOrHeader" string.');
    }
    const refMs = parseReferenceTimeMs(args.referenceTimeIso) ?? Date.now();
    const meta = inspectJwtSafe(args.tokenOrHeader, refMs, args.clockSkewToleranceSec ?? 5);
    if (!meta) {
      return {
        validJwtStructure: false,
        reason: 'Input is not a structurally valid 3-part Base64URL JWT (header.payload.signature).',
      };
    }
    return {
      validJwtStructure: true,
      ...meta,
    };
  }

  throw new Error(`Unknown tool: ${toolName}`);
}

export function createJsonRpcHandler() {
  return async function handleMessage(msg) {
    if (!msg || typeof msg !== 'object' || !msg.method) return null;
    const { id, method, params } = msg;

    if (id === undefined || id === null) return null;

    try {
      if (method === 'initialize') {
        return {
          jsonrpc: '2.0',
          id,
          result: {
            protocolVersion: params?.protocolVersion || '2024-11-05',
            capabilities: { tools: {}, prompts: {}, resources: {} },
            serverInfo: { name: 'cleanhar-mcp', version: SERVER_VERSION },
            instructions: SERVER_INSTRUCTIONS,
          },
        };
      }
      if (method === 'ping' || method === 'logging/setLevel') {
        return { jsonrpc: '2.0', id, result: {} };
      }
      if (method === 'tools/list') {
        return { jsonrpc: '2.0', id, result: { tools: TOOLS } };
      }
      if (method === 'prompts/list') {
        return { jsonrpc: '2.0', id, result: { prompts: PROMPTS } };
      }
      if (method === 'prompts/get') {
        const promptName = params?.name;
        const found = PROMPTS.find((p) => p.name === promptName);
        if (!found) {
          return {
            jsonrpc: '2.0',
            id,
            error: { code: -32602, message: `Unknown prompt: ${promptName}` },
          };
        }
        const userText =
          promptName === 'debug-auth-race-from-har'
            ? `Run diagnose_har_failures and sanitize_har_archive on this HAR 1.2 capture to pinpoint expired JWTs, token rotation races, or 4xx/5xx/CORS errors without exposing raw secrets:\n\n${params?.arguments?.harJson || '<paste HAR 1.2 JSON>'}`
            : `Run sanitize_curl_and_http_dump on the following capture and produce a safe shareable repro snippet:\n\n${params?.arguments?.rawInput || '<paste cURL or HTTP dump>'}`;
        return {
          jsonrpc: '2.0',
          id,
          result: {
            description: found.description,
            messages: [{ role: 'user', content: { type: 'text', text: userText } }],
          },
        };
      }
      if (method === 'resources/list') {
        return { jsonrpc: '2.0', id, result: { resources: RESOURCES } };
      }
      if (method === 'resources/read') {
        const uri = params?.uri;
        const meta = RESOURCES.find((r) => r.uri === uri);
        if (!meta || !(uri in RESOURCE_CONTENTS)) {
          return {
            jsonrpc: '2.0',
            id,
            error: { code: -32602, message: `Unknown resource URI: ${uri}` },
          };
        }
        return {
          jsonrpc: '2.0',
          id,
          result: {
            contents: [{ uri: meta.uri, mimeType: meta.mimeType, text: RESOURCE_CONTENTS[uri] }],
          },
        };
      }
      if (method === 'resources/templates/list') {
        return { jsonrpc: '2.0', id, result: { resourceTemplates: [] } };
      }
      if (method === 'tools/call') {
        const toolName = params?.name;
        const toolArgs = params?.arguments || {};
        const output = await executeTool(toolName, toolArgs);
        return {
          jsonrpc: '2.0',
          id,
          result: {
            content: [{ type: 'text', text: JSON.stringify(output, null, 2) }],
          },
        };
      }
      return {
        jsonrpc: '2.0',
        id,
        error: { code: -32601, message: `Method not found: ${method}` },
      };
    } catch (err) {
      return {
        jsonrpc: '2.0',
        id,
        error: { code: -32000, message: err?.message || String(err) },
      };
    }
  };
}

export function startStdioServer(stdin = process.stdin, stdout = process.stdout) {
  const handle = createJsonRpcHandler();
  let buffer = Buffer.alloc(0);
  let processing = false;

  async function processBuffer() {
    if (processing) return;
    processing = true;
    try {
      while (buffer.length > 0) {
        let trimIdx = 0;
        while (
          trimIdx < buffer.length &&
          (buffer[trimIdx] === 13 || buffer[trimIdx] === 10 || buffer[trimIdx] === 32 || buffer[trimIdx] === 9)
        ) {
          trimIdx += 1;
        }
        if (trimIdx > 0) {
          buffer = buffer.subarray(trimIdx);
          if (buffer.length === 0) return;
        }

        const headStr = buffer.subarray(0, Math.min(buffer.length, 64)).toString('utf8');
        if (/^Content-Length:/i.test(headStr)) {
          const sepIdx = buffer.indexOf('\r\n\r\n');
          if (sepIdx === -1) return;
          const headerText = buffer.subarray(0, sepIdx).toString('utf8');
          const m = headerText.match(/Content-Length:\s*(\d+)/i);
          if (!m) {
            buffer = Buffer.alloc(0);
            return;
          }
          const len = Number(m[1]);
          const bodyStart = sepIdx + 4;
          if (buffer.length < bodyStart + len) return;
          const bodyBuf = buffer.subarray(bodyStart, bodyStart + len);
          buffer = buffer.subarray(bodyStart + len);
          const msg = JSON.parse(bodyBuf.toString('utf8'));
          const reply = await handle(msg);
          if (reply) {
            const payload = Buffer.from(JSON.stringify(reply), 'utf8');
            stdout.write(`Content-Length: ${payload.length}\r\n\r\n`);
            stdout.write(payload);
          }
        } else {
          const nlIdx = buffer.indexOf('\n');
          if (nlIdx === -1) return;
          const line = buffer.subarray(0, nlIdx).toString('utf8').trim();
          buffer = buffer.subarray(nlIdx + 1);
          if (!line) continue;
          const msg = JSON.parse(line);
          const reply = await handle(msg);
          if (reply) stdout.write(`${JSON.stringify(reply)}\n`);
        }
      }
    } finally {
      processing = false;
    }
  }

  stdin.on('data', (chunk) => {
    buffer = Buffer.concat([buffer, Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)]);
    processBuffer().catch((err) => {
      process.stderr.write(`cleanhar-mcp error: ${err?.stack || err}\n`);
    });
  });
}
