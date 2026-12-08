const assert = require('assert');
const path = require('path');
const { confirmSourceWithSanitizers } = require('../out/sanitizerConfirmation.js');

async function main() {
  const noMain = path.resolve(__dirname, '..', 'test-fixtures', 'sanitizer-no-main.c');
  const result = await confirmSourceWithSanitizers(noMain, {
    compiler: 'g++',
    standard: '-std=c++17'
  });
  assert.strictEqual(result.status, 'unavailable');
  assert.match(result.detail, /reviewed harness/);
  assert.match(result.detail, /No directly executable main/);
  console.log('Sanitizer confirmation tests passed (3 checks)');
}

main().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
