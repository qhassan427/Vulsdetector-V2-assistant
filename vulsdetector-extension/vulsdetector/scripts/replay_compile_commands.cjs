#!/usr/bin/env node
'use strict';

const fs = require('fs');
const path = require('path');
const { spawnSync } = require('child_process');

function parsePlanArg(argv) {
  for (let i = 2; i < argv.length; i++) {
    const arg = argv[i];
    if (arg.startsWith('--plan=')) {
      return arg.slice('--plan='.length).replace(/^"(.*)"$/, '$1');
    }
    if (arg === '--plan' && argv[i + 1]) {
      return argv[i + 1];
    }
  }
  return null;
}

function main() {
  const planPath = parsePlanArg(process.argv);
  if (!planPath || !fs.existsSync(planPath)) {
    console.error(`VulsDetector CodeQL replay: missing or unreadable --plan=${planPath || '(none)'}`);
    process.exit(2);
  }

  let manifest;
  try {
    manifest = JSON.parse(fs.readFileSync(planPath, 'utf8'));
  } catch (err) {
    console.error(`VulsDetector CodeQL replay: invalid plan JSON: ${err.message}`);
    process.exit(2);
  }

  const entries = Array.isArray(manifest.entries) ? manifest.entries : [];
  const summaryPath = manifest.summaryPath || path.join(path.dirname(planPath), 'build-summary.json');
  let extracted = 0;
  let failed = 0;
  const errors = [];

  for (const entry of entries) {
    if (!entry || typeof entry.executable !== 'string' || !Array.isArray(entry.args)) {
      failed++;
      errors.push('Malformed replay entry');
      continue;
    }
    const outIdx = entry.args.indexOf('-o');
    if (outIdx >= 0 && entry.args[outIdx + 1]) {
      try {
        fs.mkdirSync(path.dirname(path.resolve(entry.cwd || process.cwd(), entry.args[outIdx + 1])), { recursive: true });
      } catch {
        // ignore mkdir failure; compiler will report if needed
      }
    }
    const res = spawnSync(entry.executable, entry.args, {
      cwd: entry.cwd || manifest.rootPath || process.cwd(),
      encoding: 'utf8',
      windowsHide: true,
      maxBuffer: 16 * 1024 * 1024
    });
    if (res.status === 0 && !res.error) {
      extracted++;
    } else {
      failed++;
      const detail = res.error
        ? res.error.message
        : (res.stderr || res.stdout || `exit ${res.status}`).trim().slice(0, 240);
      errors.push(`${entry.file}: ${detail}`);
      console.warn(`VulsDetector CodeQL build skipped ${entry.file}: ${detail}`);
    }
  }

  const summary = {
    extracted,
    failed,
    total: entries.length,
    buildMethod: manifest.buildMethod || 'compile-commands',
    errors: errors.slice(0, 25)
  };
  fs.mkdirSync(path.dirname(summaryPath), { recursive: true });
  fs.writeFileSync(summaryPath, JSON.stringify(summary, null, 2) + '\n', 'utf8');

  if (extracted === 0) {
    console.error(`VulsDetector CodeQL build could not compile any C/C++ source files (${failed}/${entries.length} failed).`);
    process.exit(1);
  }
}

if (require.main === module) {
  main();
}
