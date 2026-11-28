#!/usr/bin/env node
/**
 * cleanhar-mcp — GitHub Action & CI Runner
 * Blocks pull requests that commit unredacted .har archives, DevTools cURL dumps,
 * raw HTTP traces, or live Bearer/JWT/Cookie secrets in fixtures & docs with `::error` PR annotations.
 */

import fs from 'node:fs';
import path from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';
import { detectInputKind, scanUnredactedSecrets } from '../src/engine.mjs';

const CANDIDATE_EXTS = new Set(['.har', '.curl', '.http', '.rest', '.md', '.txt', '.json', '.env']);

function parseBool(val, defaultVal = true) {
  if (val === undefined || val === null || String(val).trim() === '') return defaultVal;
  const s = String(val).trim().toLowerCase();
  if (s === 'true' || s === '1' || s === 'yes') return true;
  if (s === 'false' || s === '0' || s === 'no') return false;
  return defaultVal;
}

function escapeCommandData(str) {
  return String(str ?? '')
    .replace(/%/g, '%25')
    .replace(/\r/g, '%0D')
    .replace(/\n/g, '%0A');
}

function escapeCommandProp(str) {
  return escapeCommandData(str).replace(/:/g, '%3A').replace(/,/g, '%2C');
}

export function formatGitHubError({ file, line = 1, col = 1, title, message }) {
  const props = [`file=${escapeCommandProp(file)}`, `line=${Math.max(1, Number(line) || 1)}`];
  if (col && Number(col) > 0) props.push(`col=${Number(col)}`);
  if (title) props.push(`title=${escapeCommandProp(title)}`);
  return `::error ${props.join(',')}::${escapeCommandData(message)}`;
}

function readActionInput(env, hyphenName, fallback = '') {
  const upperHyphen = `INPUT_${hyphenName.toUpperCase()}`;
  const upperUnderscore = `INPUT_${hyphenName.toUpperCase().replace(/-/g, '_')}`;
  if (env[upperHyphen] !== undefined && env[upperHyphen] !== '') return env[upperHyphen];
  if (env[upperUnderscore] !== undefined && env[upperUnderscore] !== '') return env[upperUnderscore];
  return fallback;
}

function discoverCandidateFiles(targetPaths, workspaceDir, ignoreSet) {
  const discovered = [];
  const seenAbs = new Set();

  function walk(absItem, explicitFile) {
    if (!fs.existsSync(absItem)) return;
    const st = fs.statSync(absItem);
    if (st.isDirectory()) {
      const base = path.basename(absItem);
      if (!explicitFile && ignoreSet.has(base)) return;
      for (const entry of fs.readdirSync(absItem, { withFileTypes: true })) {
        if (ignoreSet.has(entry.name)) continue;
        walk(path.join(absItem, entry.name), false);
      }
      return;
    }
    if (!st.isFile() || seenAbs.has(absItem)) return;
    const base = path.basename(absItem).toLowerCase();
    const ext = path.extname(base);
    if (!CANDIDATE_EXTS.has(ext) && !base.startsWith('.env')) return;
    seenAbs.add(absItem);
    discovered.push({ absPath: absItem, ext, base, explicitFile });
  }

  for (const rawTarget of targetPaths) {
    const abs = path.resolve(workspaceDir, rawTarget);
    walk(abs, true);
  }

  return discovered.sort((a, b) => a.absPath.localeCompare(b.absPath));
}

function writeGitHubOutput(outputFile, kvMap) {
  if (!outputFile) return;
  const lines = [];
  for (const [k, v] of Object.entries(kvMap)) {
    const str = String(v ?? '');
    if (str.includes('\n')) {
      const delim = 'EOF_CLEANHAR_MCP';
      lines.push(`${k}<<${delim}`, str, delim);
    } else {
      lines.push(`${k}=${str}`);
    }
  }
  fs.appendFileSync(outputFile, `${lines.join('\n')}\n`, 'utf8');
}

function writeStepSummary(summaryFile, report) {
  if (!summaryFile) return;
  const md = [];
  md.push(`## CleanHAR Secret & HAR Leak Gate (${report.passed ? 'PASSED' : 'BLOCKED'})`);
  md.push('');
  md.push('| Metric | Value |');
  md.push('| :--- | ---: |');
  md.push(`| Inspected Fixture & Doc Files | ${report.scannedFiles} |`);
  md.push(`| Unredacted Secrets Detected | ${report.secretsFound} |`);
  md.push('');

  if (report.findings.length > 0) {
    md.push('### Unredacted Secrets Blocked');
    md.push('');
    md.push('| File | Line | Kind | Masked Preview | Remediation |');
    md.push('| :--- | ---: | :--- | :--- | :--- |');
    for (const f of report.findings) {
      md.push(`| \`${f.file}\` | ${f.line} | \`${f.kind}\` | \`${f.redactedPreview}\` | ${f.remediation} |`);
    }
    md.push('');
  }

  fs.appendFileSync(summaryFile, `${md.join('\n')}\n`, 'utf8');
}

export function runGitHubAction({
  argv = process.argv.slice(2),
  env = process.env,
  stdout = process.stdout,
  stderr = process.stderr,
} = {}) {
  let workspaceDir = env.GITHUB_WORKSPACE ? path.resolve(env.GITHUB_WORKSPACE) : process.cwd();
  let rawPaths = readActionInput(env, 'paths', '.');
  let failOnSecrets = parseBool(readActionInput(env, 'fail-on-secrets', 'true'), true);
  let rawIgnore = readActionInput(env, 'ignore', 'node_modules,.git,dist,build,coverage,vendor');
  let jsonOnly = false;

  const cliPaths = [];
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--help' || arg === '-h') {
      stdout.write(
        'Usage: cleanhar-action [--paths <p1,p2>] [--workspace <dir>] [--no-fail-on-secrets] [--ignore <dirs>] [--json]\n'
      );
      return 0;
    }
    if (arg === '--workspace' && argv[i + 1]) workspaceDir = path.resolve(argv[++i]);
    else if (arg === '--paths' && argv[i + 1]) rawPaths = argv[++i];
    else if (arg === '--ignore' && argv[i + 1]) rawIgnore = argv[++i];
    else if (arg === '--no-fail-on-secrets') failOnSecrets = false;
    else if (arg === '--json') jsonOnly = true;
    else if (!arg.startsWith('-')) cliPaths.push(arg);
  }

  const targetPaths =
    cliPaths.length > 0
      ? cliPaths
      : String(rawPaths)
          .split(/[\r\n,\s]+/)
          .map((s) => s.trim())
          .filter(Boolean);

  const ignoreSet = new Set(
    String(rawIgnore)
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean)
  );

  const candidates = discoverCandidateFiles(targetPaths.length > 0 ? targetPaths : ['.'], workspaceDir, ignoreSet);
  let scannedFiles = 0;
  const findings = [];
  const annotations = [];

  for (const item of candidates) {
    let content;
    try {
      content = fs.readFileSync(item.absPath, 'utf8');
    } catch (err) {
      stderr.write(`WARN: Unable to read ${item.absPath}: ${err.message}\n`);
      continue;
    }

    // For generic .json files, inspect HAR captures or files containing request/headers blocks; skip package.json/glama.json
    if (item.ext === '.json') {
      const kind = detectInputKind(content);
      if (kind !== 'har' && kind !== 'har_entry') continue;
    }

    const relFile = path.relative(workspaceDir, item.absPath).split(path.sep).join('/') || path.basename(item.absPath);
    scannedFiles += 1;

    const scanRes = scanUnredactedSecrets({ content, fileName: relFile });
    for (const f of scanRes.findings) {
      findings.push(f);
      annotations.push(
        formatGitHubError({
          file: relFile,
          line: f.line,
          col: f.col,
          title: `CleanHAR Blocked Unredacted ${f.kind}`,
          message: `Detected unredacted ${f.kind} (${f.redactedPreview}) in ${relFile}:${f.line}. ${f.remediation}`,
        })
      );
    }
  }

  const shouldFail = failOnSecrets && findings.length > 0;
  const report = {
    passed: !shouldFail,
    scannedFiles,
    secretsFound: findings.length,
    findings,
  };

  if (jsonOnly) {
    stdout.write(`${JSON.stringify(report, null, 2)}\n`);
  } else {
    for (const ann of annotations) {
      stdout.write(`${ann}\n`);
    }
    stdout.write(
      `[CleanHAR Action] Scanned ${scannedFiles} file(s): ${findings.length} unredacted secret(s) detected -> ${
        report.passed ? 'PASS' : 'BLOCKED'
      }\n`
    );
  }

  writeGitHubOutput(env.GITHUB_OUTPUT, {
    'scanned-files': String(scannedFiles),
    'secrets-found': String(findings.length),
    'report-json': JSON.stringify(report),
  });
  writeStepSummary(env.GITHUB_STEP_SUMMARY, report);

  return shouldFail ? 1 : 0;
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  process.exit(runGitHubAction());
}
