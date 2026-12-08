'use strict';
const fs = require('fs');
const path = require('path');
const { captureAll } = require('./harness.cjs');
const { captureVerification } = require('./verification.cjs');

(async () => {
  const outDir = path.resolve(process.argv[2] || __dirname);
  const result = await captureAll();
  fs.mkdirSync(outDir, { recursive: true });
  for (const [key, value] of Object.entries(result)) {
    const name = key.replace(/[:.]/g, '_') + '.golden.json';
    fs.writeFileSync(path.join(outDir, name), JSON.stringify(value, null, 2) + '\n', 'utf8');
    console.log(`${name}: ${value.findingCount} findings`);
  }
  const verification = await captureVerification();
  fs.writeFileSync(path.join(outDir, 'verification.golden.json'), JSON.stringify(verification, null, 2) + '\n', 'utf8');
  console.log(`verification.golden.json: ${Object.keys(verification).length} cases`);
  process.exit(0);
})().catch(e => { console.error(e && e.stack || e); process.exit(1); });
