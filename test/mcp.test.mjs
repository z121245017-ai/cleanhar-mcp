import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import { runGitHubAction } from '../bin/github-action.mjs';
import { SERVER_INSTRUCTIONS, SERVER_VERSION, TOOLS, createJsonRpcHandler, executeTool } from '../src/mcpServer.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = path.resolve(__dirname, '..');
const BIN_MCP = path.join(ROOT_DIR, 'bin', 'cleanhar-mcp.mjs');

function b64urlJson(obj) {
  return Buffer.from(JSON.stringify(obj), 'utf8')
    .toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/g, '');
}

function makeTestJwt(header, payload, sig = 'sig_verification_bytes_998877') {
  return `${b64urlJson(header)}.${b64urlJson(payload)}.${sig}`;
}

function startEmptyEnvMcpProcess() {
  return spawn(process.execPath, [BIN_MCP], {
    cwd: ROOT_DIR,
    env: { PATH: process.env.PATH || '' },
    stdio: ['pipe', 'pipe', 'pipe'],
  });
}

test('1. Dockerfile, .dockerignore, glama.json, action.yml, LICENSE, and README.md meet Glama TDQS Grade A & Action standards', () => {
  const dockerfile = fs.readFileSync(path.join(ROOT_DIR, 'Dockerfile'), 'utf8');
  assert.match(dockerfile, /^FROM node:22-alpine/m);
  assert.match(dockerfile, /^USER node$/m);
  assert.match(dockerfile, /^ENTRYPOINT \["node", "\/app\/bin\/cleanhar-mcp\.mjs"\]$/m);

  const dockerignore = fs.readFileSync(path.join(ROOT_DIR, '.dockerignore'), 'utf8');
  assert.match(dockerignore, /^\.git$/m);
  assert.match(dockerignore, /^node_modules$/m);
  assert.match(dockerignore, /^\.env$/m);

  const glama = JSON.parse(fs.readFileSync(path.join(ROOT_DIR, 'glama.json'), 'utf8'));
  assert.equal(glama.$schema, 'https://glama.ai/mcp/schemas/server.json');
  assert.deepEqual(glama.maintainers, ['z121245017-ai']);

  const actionYml = fs.readFileSync(path.join(ROOT_DIR, 'action.yml'), 'utf8');
  assert.match(actionYml, /using:\s*'node20'/);
  assert.match(actionYml, /main:\s*'bin\/github-action\.mjs'/);

  const readme = fs.readFileSync(path.join(ROOT_DIR, 'README.md'), 'utf8');
  assert.match(readme, /https:\/\/glama\.ai\/mcp\/servers\/z121245017-ai\/cleanhar-mcp\/badges\/score\.svg/);
});

test('2. JSON-RPC handler initializes with rich SERVER_INSTRUCTIONS and exposes 4 strict tools with safety annotations', async () => {
  const handle = createJsonRpcHandler();
  const initRes = await handle({
    jsonrpc: '2.0',
    id: 1,
    method: 'initialize',
    params: { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'unit-test', version: '1.0.0' } },
  });
  assert.equal(initRes.result.serverInfo.name, 'cleanhar-mcp');
  assert.equal(initRes.result.serverInfo.version, SERVER_VERSION);
  assert.ok(SERVER_INSTRUCTIONS.length >= 80);

  const listRes = await handle({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} });
  const tools = listRes.result.tools;
  assert.equal(tools.length, 4);
  assert.deepEqual(
    tools.map((t) => t.name),
    [
      'sanitize_har_archive',
      'sanitize_curl_and_http_dump',
      'diagnose_har_failures',
      'inspect_jwt_metadata_safe',
    ]
  );

  for (const t of tools) {
    assert.ok(t.description.length >= 40, `${t.name} description should be >= 40 chars`);
    assert.equal(t.inputSchema.additionalProperties, false, `${t.name} must set additionalProperties: false`);
    assert.equal(t.annotations.readOnlyHint, true);
    assert.equal(t.annotations.destructiveHint, false);
    assert.equal(t.annotations.idempotentHint, true);
    assert.equal(t.annotations.openWorldHint, false);
  }
});

test('3. JSON-RPC handler serves prompts/list, prompts/get, resources/list, and resources/read cleanly', async () => {
  const handle = createJsonRpcHandler();
  const pList = await handle({ jsonrpc: '2.0', id: 10, method: 'prompts/list', params: {} });
  assert.equal(pList.result.prompts.length, 2);

  const pGet = await handle({
    jsonrpc: '2.0',
    id: 11,
    method: 'prompts/get',
    params: { name: 'debug-auth-race-from-har', arguments: { harJson: '{"log":{"entries":[]}}' } },
  });
  assert.match(pGet.result.messages[0].content.text, /diagnose_har_failures/);

  const rList = await handle({ jsonrpc: '2.0', id: 12, method: 'resources/list', params: {} });
  assert.equal(rList.result.resources.length, 2);

  const rRead = await handle({
    jsonrpc: '2.0',
    id: 13,
    method: 'resources/read',
    params: { uri: 'cleanhar://guides/correlation-preserving-redaction' },
  });
  assert.match(rRead.result.contents[0].text, /HMAC-SHA256/);
});

test('4. empty-env stdio MCP server answers newline-delimited JSON-RPC (NDJSON)', async () => {
  const child = startEmptyEnvMcpProcess();
  try {
    const replyPromise = new Promise((resolve, reject) => {
      let buf = '';
      child.stdout.on('data', (chunk) => {
        buf += chunk.toString('utf8');
        const lines = buf.split('\n').filter(Boolean);
        if (lines.length >= 2) {
          resolve(lines.map((l) => JSON.parse(l)));
        }
      });
      child.on('error', reject);
    });

    child.stdin.write(
      JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2024-11-05' } }) + '\n'
    );
    child.stdin.write(JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized', params: {} }) + '\n');
    child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} }) + '\n');

    const replies = await replyPromise;
    assert.equal(replies[0].id, 1);
    assert.equal(replies[1].id, 2);
    assert.equal(replies[1].result.tools.length, 4);
  } finally {
    child.kill('SIGTERM');
  }
});

test('5. empty-env stdio MCP server answers Content-Length framed JSON-RPC', async () => {
  const child = startEmptyEnvMcpProcess();
  try {
    const reqPayload = Buffer.from(
      JSON.stringify({ jsonrpc: '2.0', id: 77, method: 'tools/list', params: {} }),
      'utf8'
    );
    const replyPromise = new Promise((resolve, reject) => {
      let buf = Buffer.alloc(0);
      child.stdout.on('data', (chunk) => {
        buf = Buffer.concat([buf, chunk]);
        const sep = buf.indexOf('\r\n\r\n');
        if (sep !== -1) {
          const header = buf.subarray(0, sep).toString('utf8');
          const m = header.match(/Content-Length:\s*(\d+)/i);
          const len = Number(m[1]);
          if (buf.length >= sep + 4 + len) {
            const jsonStr = buf.subarray(sep + 4, sep + 4 + len).toString('utf8');
            resolve(JSON.parse(jsonStr));
          }
        }
      });
      child.on('error', reject);
    });

    child.stdin.write(`Content-Length: ${reqPayload.length}\r\n\r\n`);
    child.stdin.write(reqPayload);

    const reply = await replyPromise;
    assert.equal(reply.id, 77);
    assert.equal(reply.result.tools.length, 4);
  } finally {
    child.kill('SIGTERM');
  }
});

test('6. sanitize_har_archive preserves HMAC-SHA256 correlation across expired vs rotated JWTs with 0% secret exposure', async () => {
  const refSec = Math.floor(Date.parse('2026-11-28T12:00:00Z') / 1000);
  const expiredJwt = makeTestJwt(
    { alg: 'HS256', typ: 'JWT' },
    { iss: 'https://auth.acme.example', sub: 'emp_secret_user_8899', email: 'buyer@acme.example', exp: refSec - 600 },
    'raw_sig_alpha_secret'
  );
  const freshJwt = makeTestJwt(
    { alg: 'HS256', typ: 'JWT' },
    { iss: 'https://auth.acme.example', sub: 'emp_secret_user_8899', email: 'buyer@acme.example', exp: refSec + 900 },
    'raw_sig_beta_secret'
  );

  const harInput = JSON.stringify({
    log: {
      version: '1.2',
      entries: [
        {
          startedDateTime: '2026-11-28T12:00:00Z',
          time: 140,
          request: {
            method: 'GET',
            url: 'https://api.acme.example/v1/profile',
            headers: [{ name: 'Authorization', value: `Bearer ${expiredJwt}` }],
          },
          response: { status: 401, statusText: 'Unauthorized', headers: [] },
        },
        {
          startedDateTime: '2026-11-28T12:00:02Z',
          time: 95,
          request: {
            method: 'POST',
            url: 'https://api.acme.example/v1/auth/refresh',
            headers: [],
            postData: {
              mimeType: 'application/json',
              text: JSON.stringify({ refresh_token: 'rt_live_FAKE_SAMPLE_9988776655' }),
            },
          },
          response: {
            status: 200,
            statusText: 'OK',
            headers: [],
            content: { mimeType: 'application/json', text: JSON.stringify({ access_token: freshJwt }) },
          },
        },
        {
          startedDateTime: '2026-11-28T12:00:03Z',
          time: 80,
          request: {
            method: 'GET',
            url: 'https://api.acme.example/v1/orders',
            headers: [{ name: 'Authorization', value: `Bearer ${expiredJwt}` }],
          },
          response: { status: 401, statusText: 'Unauthorized', headers: [] },
        },
      ],
    },
  });

  const out = await executeTool('sanitize_har_archive', {
    harJson: harInput,
    sessionSalt: 'fixed-unit-test-salt',
    referenceTimeIso: '2026-11-28T12:00:00Z',
  });

  assert.equal(out.summary.totalEntries, 3);
  assert.equal(out.summary.tokenRotationDetected, true);
  assert.equal(out.summary.expiredJwtUses, 2);
  assert.doesNotMatch(out.sanitizedHarJson, /raw_sig_alpha_secret|raw_sig_beta_secret|emp_secret_user_8899|rt_live_FAKE/);
  assert.match(out.sanitizedHarJson, /\[JWT#1_[0-9a-f]{4} · alg:HS256 · iss:auth\.acme\.example · EXPIRED -10m\]/);
  assert.match(out.sanitizedHarJson, /\[JWT#2_[0-9a-f]{4} · alg:HS256 · iss:auth\.acme\.example · exp:\+15m\]/);
});

test('7. sanitize_har_archive scrubs Cookies, Set-Cookie attributes, query params, and Base64 response bodies', async () => {
  const b64Json = Buffer.from(JSON.stringify({ api_key: 'sk_live_FAKE_SAMPLE_KEY_1234567890abcdef', userEmail: 'ops@acme.example' })).toString('base64');
  const harInput = JSON.stringify({
    log: {
      version: '1.2',
      entries: [
        {
          startedDateTime: '2026-11-28T12:00:00Z',
          time: 55,
          request: {
            method: 'GET',
            url: 'https://api.acme.example/v1/callback?code=oauth_code_FAKE_SAMPLE_9911&mode=fast',
            headers: [{ name: 'Cookie', value: 'sid=sess_FAKE_SAMPLE_cookie_8877; theme=dark' }],
          },
          response: {
            status: 200,
            headers: [{ name: 'Set-Cookie', value: 'sid=sess_FAKE_SAMPLE_cookie_8877; Path=/; HttpOnly; Secure' }],
            content: { mimeType: 'application/json', encoding: 'base64', text: b64Json },
          },
        },
      ],
    },
  });

  const out = await executeTool('sanitize_har_archive', { harJson: harInput, sessionSalt: 'cookie-salt' });
  assert.doesNotMatch(out.sanitizedHarJson, /oauth_code_FAKE|sess_FAKE_SAMPLE|sk_live_FAKE|ops@acme\.example/);
  assert.match(out.sanitizedHarJson, /Path=\/; HttpOnly; Secure/);
  assert.match(out.sanitizedHarJson, /\[APIKEY#1_[0-9a-f]{4}\]/);
  assert.match(out.sanitizedHarJson, /\[EMAIL#1_[0-9a-f]{4}\]/);
});

test('8. sanitize_curl_and_http_dump scrubs DevTools ANSI-C cURL, raw HTTP traces, and .env DSN strings', async () => {
  const curlInput = `curl $'https://api.acme.example/v1/pay?api_key=key_FAKE_SAMPLE_7788' \\\n  -H $'Authorization: Bearer tok_FAKE_SAMPLE_secret_112233' \\\n  --data-raw $'{"password":"pw_FAKE_SAMPLE_value"}'`;
  const curlOut = await executeTool('sanitize_curl_and_http_dump', { rawInput: curlInput, sessionSalt: 's1' });
  assert.equal(curlOut.detectedFormat, 'curl');
  assert.doesNotMatch(curlOut.sanitizedOutput, /key_FAKE_SAMPLE|tok_FAKE_SAMPLE|pw_FAKE_SAMPLE/);
  assert.match(curlOut.sanitizedOutput, /Bearer \[BEARER#1_[0-9a-f]{4}\]/);

  const envInput = `DATABASE_URL="postgres://dbadmin:super_FAKE_SAMPLE_pass@db.acme.example:5432/prod"\nSTRIPE_API_KEY="sk_live_FAKE_SAMPLE_KEY_998877665544"`;
  const envOut = await executeTool('sanitize_curl_and_http_dump', { rawInput: envInput, sessionSalt: 's2' });
  assert.equal(envOut.detectedFormat, 'dotenv');
  assert.doesNotMatch(envOut.sanitizedOutput, /super_FAKE_SAMPLE_pass|sk_live_FAKE_SAMPLE_KEY/);
  assert.match(envOut.sanitizedOutput, /postgres:\/\/\[BASIC#1_[0-9a-f]{4}\]@db\.acme\.example:5432\/prod/);
});

test('9. diagnose_har_failures extracts 4xx/5xx/CORS/slow requests, P50/P95 latency, and Markdown incident summary', async () => {
  const harInput = JSON.stringify({
    log: {
      version: '1.2',
      entries: [
        {
          startedDateTime: '2026-11-28T12:00:00Z',
          time: 120,
          request: { method: 'GET', url: 'https://api.acme.example/v1/health', headers: [] },
          response: { status: 200, statusText: 'OK', headers: [] },
        },
        {
          startedDateTime: '2026-11-28T12:00:01Z',
          time: 1850,
          request: {
            method: 'POST',
            url: 'https://api.acme.example/v1/checkout',
            headers: [
              { name: 'Origin', value: 'https://shop.acme.example' },
              { name: 'X-Api-Key', value: 'ak_FAKE_SAMPLE_99001122' },
            ],
          },
          response: { status: 502, statusText: 'Bad Gateway', headers: [] },
        },
      ],
    },
  });

  const diag = await executeTool('diagnose_har_failures', {
    harJson: harInput,
    slowThresholdMs: 1000,
    reportLanguage: 'en',
  });

  assert.equal(diag.forensics.totalEntries, 2);
  assert.equal(diag.forensics.failingCount, 1);
  assert.equal(diag.forensics.p95LatencyMs, 1850);
  assert.ok(diag.primarySuspect.flags.includes('HTTP_5XX'));
  assert.ok(diag.primarySuspect.flags.includes('SLOW_REQUEST'));
  assert.ok(diag.primarySuspect.flags.includes('CORS_OR_BLOCKED'));
  assert.doesNotMatch(diag.markdownReport, /ak_FAKE_SAMPLE_99001122/);
  assert.match(diag.markdownReport, /Flagged Requests Waterfall/);
});

test('10. inspect_jwt_metadata_safe decodes alg, issDomain, and expiry without returning raw sub, PII, or signature', async () => {
  const refSec = Math.floor(Date.parse('2026-11-28T12:00:00Z') / 1000);
  const jwt = makeTestJwt(
    { alg: 'RS256', typ: 'JWT', kid: 'private_kid_9911' },
    {
      iss: 'https://login.acme.example/oauth2',
      sub: 'sensitive_user_id_445566',
      email: 'ceo@acme.example',
      name: 'Sensitive Person',
      iat: refSec - 300,
      exp: refSec + 1800,
    },
    'super_secret_rsa_signature_bytes'
  );

  const meta = await executeTool('inspect_jwt_metadata_safe', {
    tokenOrHeader: `Authorization: Bearer ${jwt}`,
    referenceTimeIso: '2026-11-28T12:00:00Z',
  });

  const serialized = JSON.stringify(meta);
  assert.equal(meta.validJwtStructure, true);
  assert.equal(meta.alg, 'RS256');
  assert.equal(meta.issDomain, 'login.acme.example');
  assert.equal(meta.hasSub, true);
  assert.equal(meta.expired, false);
  assert.equal(meta.statusBadge, 'exp:+30m');
  assert.doesNotMatch(serialized, /sensitive_user_id_445566|ceo@acme\.example|Sensitive Person|super_secret_rsa_signature|private_kid_9911/);
});

test('11. inspect_jwt_metadata_safe flags alg:none and future nbf clock skew, and handles non-JWT input gracefully', async () => {
  const refSec = Math.floor(Date.parse('2026-11-28T12:00:00Z') / 1000);
  const unsafeJwt = makeTestJwt({ alg: 'none', typ: 'JWT' }, { nbf: refSec + 120, exp: refSec + 600 }, '');

  const meta = await executeTool('inspect_jwt_metadata_safe', {
    tokenOrHeader: unsafeJwt,
    referenceTimeIso: '2026-11-28T12:00:00Z',
    clockSkewToleranceSec: 5,
  });

  assert.equal(meta.validJwtStructure, true);
  assert.equal(meta.notYetValid, true);
  assert.ok(meta.anomalies.includes('JWT_ALG_NONE'));
  assert.ok(meta.anomalies.includes('TOKEN_NOT_YET_VALID'));

  const invalid = await executeTool('inspect_jwt_metadata_safe', { tokenOrHeader: 'not_a_jwt_token_at_all' });
  assert.equal(invalid.validJwtStructure, false);
});

test('12. CLI --list and --cli execute deterministically from child process', () => {
  const listRun = spawnSync(process.execPath, [BIN_MCP, '--list'], { encoding: 'utf8' });
  assert.equal(listRun.status, 0);
  const tools = JSON.parse(listRun.stdout);
  assert.equal(tools.length, 4);

  const cliRun = spawnSync(
    process.execPath,
    [
      BIN_MCP,
      '--cli',
      'sanitize_curl_and_http_dump',
      JSON.stringify({ rawInput: 'curl https://api.acme.example/v1/me -H "Authorization: Bearer live_FAKE_SAMPLE_tok_12345"' }),
    ],
    { encoding: 'utf8' }
  );
  assert.equal(cliRun.status, 0);
  const parsed = JSON.parse(cliRun.stdout);
  assert.equal(parsed.detectedFormat, 'curl');
  assert.doesNotMatch(parsed.sanitizedOutput, /live_FAKE_SAMPLE_tok_12345/);
});

test('13. GitHub Action exits 1 with ::error file=...,line=...:: PR annotations on unredacted .har and Markdown curl secrets', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cleanhar-action-leak-'));
  try {
    const jwt = makeTestJwt({ alg: 'HS256', typ: 'JWT' }, { sub: 'u1', exp: 1800000000 }, 'sig_unredacted_1234');
    fs.writeFileSync(
      path.join(tmpDir, 'leaked.har'),
      JSON.stringify(
        {
          log: {
            version: '1.2',
            entries: [
              {
                request: {
                  method: 'GET',
                  url: 'https://api.acme.example/v1/secret',
                  headers: [{ name: 'Authorization', value: `Bearer ${jwt}` }],
                },
                response: { status: 200, headers: [] },
              },
            ],
          },
        },
        null,
        2
      ),
      'utf8'
    );
    fs.writeFileSync(
      path.join(tmpDir, 'REPRO.md'),
      '# Bug Repro\n```bash\ncurl https://api.acme.example/v1/items -H "Authorization: Bearer secret_bearer_token_99887766"\n```\n',
      'utf8'
    );

    const outFile = path.join(tmpDir, 'gh_out.txt');
    const sumFile = path.join(tmpDir, 'gh_sum.md');
    let stdoutBuf = '';
    const code = runGitHubAction({
      argv: ['--workspace', tmpDir, '--paths', 'leaked.har,REPRO.md'],
      env: { GITHUB_WORKSPACE: tmpDir, GITHUB_OUTPUT: outFile, GITHUB_STEP_SUMMARY: sumFile },
      stdout: { write: (s) => { stdoutBuf += s; } },
      stderr: { write: () => {} },
    });

    assert.equal(code, 1);
    assert.match(stdoutBuf, /::error file=leaked\.har,line=\d+/);
    assert.match(stdoutBuf, /::error file=REPRO\.md,line=3/);
    assert.match(fs.readFileSync(outFile, 'utf8'), /secrets-found=[2-9]/);
    assert.match(fs.readFileSync(sumFile, 'utf8'), /BLOCKED/);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('14. GitHub Action exits 0 on sanitized .har fixtures and clean documentation', () => {
  let stdoutBuf = '';
  const code = runGitHubAction({
    argv: ['--workspace', ROOT_DIR, '--paths', 'examples/sanitized-sample.har,README.md'],
    env: { GITHUB_WORKSPACE: ROOT_DIR },
    stdout: { write: (s) => { stdoutBuf += s; } },
    stderr: { write: () => {} },
  });

  assert.equal(code, 0);
  assert.match(stdoutBuf, /0 unredacted secret\(s\) detected -> PASS/);
});
