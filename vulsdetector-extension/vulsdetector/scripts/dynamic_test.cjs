const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync } = require('child_process');

const root = fs.mkdtempSync(path.join(os.tmpdir(), 'vulsdetector-dynamic-'));
const compiler = process.env.CXX || 'g++';

function compileAndRun(name, source) {
  const sourcePath = path.join(root, `${name}.cpp`);
  const executable = path.join(root, `${name}.exe`);
  fs.writeFileSync(sourcePath, source, 'utf8');
  execFileSync(compiler, ['-std=c++17', '-O1', '-g', '-fno-omit-frame-pointer', '-fsanitize=address,undefined', sourcePath, '-o', executable], { stdio: 'pipe' });
  try {
    return execFileSync(executable, [], {
      encoding: 'utf8', timeout: 10000,
      env: { ...process.env, ASAN_OPTIONS: 'abort_on_error=1:detect_leaks=0', UBSAN_OPTIONS: 'halt_on_error=1' },
      stdio: 'pipe'
    });
  } catch (error) {
    return `${error.stdout || ''}\n${error.stderr || ''}\n${error.message || ''}`;
  }
}

try {
  const vulnerable = compileAndRun('overflow', `#include <cstring>\nint main(){ char dst[8]; volatile int n=16; char src[16]{}; std::memcpy(dst,src,n); return dst[0]; }`);
  assert(/AddressSanitizer|runtime error:|buffer-overflow|DEADLYSIGNAL/i.test(vulnerable), 'sanitizer did not detect the known overflow fixture');

  const safe = compileAndRun('safe_copy', `#include <cstring>\nint main(){ char dst[8]; char src[8]{}; std::memcpy(dst,src,sizeof(dst)); return dst[0]; }`);
  assert(!/AddressSanitizer|runtime error:|buffer-overflow|DEADLYSIGNAL/i.test(safe), 'sanitizer reported the matched safe fixture');
  console.log('Dynamic sanitizer tests passed (vulnerable detected, matched safe case clean)');
} catch (error) {
  const stderrStr = String(error.stderr || '');
  if (/unrecognized|cannot find|not recognized|ENOENT|unsupported/i.test(`${stderrStr} ${error.message || ''}`)) {
    const cmdLine = `${compiler} -std=c++17 -O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined <source> -o <executable>`;
    const failureReason = stderrStr.trim() || String(error.message || error).split(/\r?\n/)[0];
    console.log(`Dynamic sanitizer tests skipped.`);
    console.log(`  Compiler command: ${cmdLine}`);
    console.log(`  Failure reason: ${failureReason.replace(/\r?\n/g, ' ')}`);
  } else {
    throw error;
  }
} finally {
  fs.rmSync(root, { recursive: true, force: true });
}
