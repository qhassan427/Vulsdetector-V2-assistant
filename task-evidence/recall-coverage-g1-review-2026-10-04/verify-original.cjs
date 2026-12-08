const fs = require('node:fs'), path = require('node:path'), crypto = require('node:crypto');
const baseline = JSON.parse(fs.readFileSync('D:/FYP/task-evidence/recall-coverage-plan-2026-10-04/worktree-baseline.json', 'utf8'));
const changed = baseline.receipts.filter(receipt => crypto.createHash('sha256').update(fs.readFileSync(path.join('D:/FYP', receipt.file))).digest('hex') !== receipt.sha256);
console.log(JSON.stringify({checked: baseline.receipts.length, changed: changed.map(receipt => receipt.file)}));
process.exitCode = changed.length ? 1 : 0;
