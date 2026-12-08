const fs = require('fs');
const path = require('path');
const root = path.resolve(__dirname, '..');
const { WorkspaceContext } = require(path.join(root, 'out', 'workspaceContext.js'));

const repo = path.join(root, '.vulsdetector-tmp', 'unseen-repos', 'tinyproxy');
const files = [];
(function walk(d) {
  for (const e of fs.readdirSync(d, { withFileTypes: true })) {
    if (e.name === '.git') continue;
    const p = path.join(d, e.name);
    if (e.isDirectory()) walk(p);
    else if (/\.(c|h)$/.test(e.name)) files.push(p);
  }
})(repo);

const ctx = new WorkspaceContext();
const stats = ctx.build(files.map(f => ({ file: path.relative(repo, f).replace(/\\/g, '/'), source: fs.readFileSync(f, 'utf8') })));
console.log('indexed:', JSON.stringify(stats));
console.log('isReady:', ctx.isReady);

console.log('\nWorkspaceContext methods:', Object.getOwnPropertyNames(Object.getPrototypeOf(ctx)).join(', '));

for (const name of ['IPV6_LEN', 'MAXBUFFSIZE', 'PACKAGE']) {
  console.log(`macroValue(${name}) =`, JSON.stringify(ctx.macroValue(name)));
}

console.log('\n=== evaluateExpression (the folding bridge) ===');
for (const expr of ['IPV6_LEN', 'IPV6_LEN-4', 'IPV6_LEN - 4', 'MAXBUFFSIZE', '16', 'sizeof(x)']) {
  console.log(`  ${JSON.stringify(expr).padEnd(16)} =>`, JSON.stringify(ctx.evaluateExpression(expr)));
}
