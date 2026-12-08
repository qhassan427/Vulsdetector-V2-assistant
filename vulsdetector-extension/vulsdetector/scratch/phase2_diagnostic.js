const fs = require('fs');
const path = require('path');
const { execFileSync, spawnSync } = require('child_process');
const { adjudicateAlert } = require('../out/adjudication.js');

const root = path.resolve(__dirname, '..');
const corpusDir = path.join(root, 'tests', 'corpus');
const rulesPath = path.join(root, 'rules', 'vulsdetector-semgrep-rules-v2.yaml');
const cppcheckCommand = process.platform === 'win32' && fs.existsSync('C:\\msys64\\ucrt64\\bin\\cppcheck.exe')
  ? 'C:\\msys64\\ucrt64\\bin\\cppcheck.exe'
  : 'cppcheck';

function runSemgrep(file) {
  const stdout = execFileSync('python', [
    '-c', 'from semgrep.console_scripts.pysemgrep import main; main()',
    '--config', rulesPath, '--json', '--quiet', path.join(corpusDir, file)
  ], { cwd: root, encoding: 'utf8' });
  return JSON.parse(stdout).results.map(result => ({
    engine: 'semgrep', ruleId: result.check_id.replace(/^rules\./, ''),
    cwe: result.extra?.metadata?.cwe || 'CWE-unknown',
    startLine: result.start.line, endLine: result.end.line,
    message: result.extra?.message?.trim() || ''
  }));
}

function attributes(text) {
  return Object.fromEntries([...text.matchAll(/([A-Za-z0-9_]+)="([^"]*)"/g)].map(match => [match[1], match[2]]));
}

function runCppcheck(file) {
  const result = spawnSync(cppcheckCommand, ['--enable=warning', '--xml', '--xml-version=2', path.join(corpusDir, file)], {
    cwd: root, encoding: 'utf8'
  });
  if (result.error) return [];
  const xml = result.stderr || '';
  return [...xml.matchAll(/<error\s+([^>]+)>([\s\S]*?)<\/error>/g)].map(match => {
    const error = attributes(match[1]);
    const location = attributes(/<location\s+([^>]+)\/>/.exec(match[2])?.[1] || '');
    return {
      engine: 'cppcheck', ruleId: error.id || 'unknown', cwe: error.cwe ? `CWE-${error.cwe}` : 'CWE-unknown',
      startLine: Number(location.line || 1), endLine: Number(location.line || 1), message: error.msg || ''
    };
  });
}

const testFiles = ['double_free.cpp', 'null_dereference.cpp', 'unsafe_memory_copy.cpp'];

for (const file of testFiles) {
  console.log(`\n=================== FILE: ${file} ===================`);
  const semgrepFindings = runSemgrep(file);
  const cppcheckFindings = runCppcheck(file);
  console.log('Semgrep findings count:', semgrepFindings.length);
  semgrepFindings.forEach(f => console.log(`  L${f.startLine}-L${f.endLine}: [${f.cwe}] ${f.ruleId}`));
  console.log('Cppcheck findings count:', cppcheckFindings.length);
  cppcheckFindings.forEach(f => console.log(`  L${f.startLine}-L${f.endLine}: [${f.cwe}] ${f.ruleId} - ${f.message}`));

  const lines = fs.readFileSync(path.join(corpusDir, file), 'utf8').split(/\r?\n/);
  // Find all void functions
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const funcMatch = /void\s+([A-Za-z0-9_]+)\s*\(/.exec(line);
    if (funcMatch) {
      const funcName = funcMatch[1];
      // find function end line
      let endLine = i + 1;
      let depth = 0;
      let started = false;
      for (let j = i; j < lines.length; j++) {
        for (const char of lines[j]) {
          if (char === '{') { depth++; started = true; }
          if (char === '}') { depth--; }
        }
        if (started && depth === 0) {
          endLine = j + 1;
          break;
        }
      }
      const startLine = i + 1;
      const funcSemgrep = semgrepFindings.filter(f => f.startLine >= startLine && f.startLine <= endLine);
      const funcCppcheck = cppcheckFindings.filter(f => f.startLine >= startLine && f.startLine <= endLine);
      
      console.log(`\nFunction: ${funcName} (L${startLine}-L${endLine})`);
      console.log('  Semgrep alerts:', funcSemgrep.map(f => `${f.cwe}:${f.ruleId} (L${f.startLine})`).join(', ') || 'NONE');
      console.log('  Cppcheck alerts:', funcCppcheck.map(f => `${f.cwe}:${f.ruleId} (L${f.startLine})`).join(', ') || 'NONE');

      const code = lines.slice(startLine - 1, endLine).join('\n');
      const allAlerts = [...funcSemgrep, ...funcCppcheck];
      if (allAlerts.length > 0) {
        for (const alert of allAlerts) {
          const findingCode = lines.slice(alert.startLine - 1, alert.endLine).join('\n');
          const adj = adjudicateAlert({
            file, startLine: alert.startLine, endLine: alert.endLine,
            cwe: alert.cwe, ruleId: alert.ruleId, engine: alert.engine,
            message: alert.message, code, findingCode
          });
          const ev = adj.packet.semanticEvidence.find(item => item.verdict !== 'inconclusive') || adj.packet.semanticEvidence[0];
          console.log(`  Adjudication for ${alert.ruleId} (L${alert.startLine}): Tier=${adj.tier}, Score=${adj.score.toFixed(2)}, Verdict=${ev?.verdict}, Reason="${ev?.reason}"`);
        }
      } else {
        // Test synthetic adjudication for safe/deceptive cases with no scanner alerts
        const adj = adjudicateAlert({
          file, startLine, endLine,
          cwe: 'CWE-unknown', ruleId: 'synthetic-check', engine: 'semgrep',
          code, findingCode: code
        });
        const ev = adj.packet.semanticEvidence.find(item => item.verdict !== 'inconclusive') || adj.packet.semanticEvidence[0];
        console.log(`  Synthetic Adjudication: Tier=${adj.tier}, Score=${adj.score.toFixed(2)}, Verdict=${ev?.verdict}, Reason="${ev?.reason}"`);
      }
    }
  }
}
