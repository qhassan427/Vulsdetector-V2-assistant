'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const modulePath = path.resolve(__dirname, '../out/codeqlRepair.js');
const api = fs.existsSync(modulePath) ? require(modulePath) : {};
assert.equal(typeof api.verifyCodeQLRepair, 'function', 'CodeQL repair verification must be implemented');

const result = (ruleId, line, file = 'main.cpp') => ({ ruleId, message: { text: 'unsafe access' }, locations: [{ physicalLocation: { artifactLocation: { uri: file }, region: { startLine: line, endLine: line } } }] });
const sarif = results => ({ version: '2.1.0', runs: [{ tool: { driver: { rules: [{ id: 'cpp/use-after-free' }, { id: 'cpp/other' }] } }, invocations: [{ executionSuccessful: true }], results }] });
let checks = 0;
async function scenario(change, expected) {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'codeql-repair-test-'));
    try {
        const project = path.join(root, 'project');
        const queries = path.join(root, 'queries');
        fs.mkdirSync(project); fs.mkdirSync(queries);
        fs.writeFileSync(path.join(project, 'CMakeLists.txt'), 'project(test)');
        const original = 'int f() {\n int *p = new int(42);\n delete p;\n return *p;\n}\nint other;\n';
        const patched = 'int f() {\n int *p = new int(42);\n int value = *p;\n delete p;\n return value;\n}\nint other;\n';
        fs.writeFileSync(path.join(project, 'main.cpp'), original);
        fs.writeFileSync(path.join(queries, 'qlpack.yml'), 'name: test/queries\nversion: 1.0.0');
        const query = path.join(queries, 'uaf.ql');
        fs.writeFileSync(query, '/** @id cpp/use-after-free */');
        const state = { baseline: sarif([result('cpp/use-after-free', 4), result('cpp/other', 6)]), patched: sarif([result('cpp/other', 7)]), query, project, queries };
        change(state);
        const calls = [];
        const options = { workspaceRoot: project, file: path.join(project, 'main.cpp'), originalSource: original, patchedSource: patched,
            ruleId: 'cpp/use-after-free', alertStart: 4, alertEnd: 4, replacementStart: 1, originalEnd: 5, replacementEnd: 6,
            codeqlCommand: 'codeql', cmakeCommand: 'cmake', cCompiler: 'gcc', cppCompiler: 'g++', querySpecs: [query], timeoutMs: 10000,
            isCurrent: () => !state.stale };
        if (state.staleSource) options.originalSource += '// outdated source';
        const runner = async (cmd, args, opts) => {
            calls.push({ cmd, args, cwd: opts.cwd });
            if (state.fail && args.includes(state.fail)) throw new Error('simulated build / timeout failure');
            if (args[0] === 'version') return { stdout: 'CodeQL test-version' };
            if (args[0] === 'resolve' && args[1] === 'queries') return { stdout: JSON.stringify([query]) };
            if (args[0] === 'resolve' && args[1] === 'library-path') return { stdout: JSON.stringify({ libraryPath: [queries], dbscheme: query }) };
            if (args[0] === 'database' && args[1] === 'analyze') {
                const output = args.find(a => a.startsWith('--output=')).slice(9);
                const baseline = output.includes('baseline');
                fs.writeFileSync(output, JSON.stringify(baseline ? state.baseline : state.patched));
                if (!baseline && state.mutate) state.mutate();
                if (state.mutateSnapshot) fs.appendFileSync(path.join(opts.cwd, 'CMakeLists.txt'), '\n# mutated by build');
            }
            return { stdout: '' };
        };
        const actual = await api.verifyCodeQLRepair(options, runner);
        assert.equal(actual.passed, expected, actual.message);
        assert.equal(fs.readFileSync(options.file, 'utf8'), state.liveChanged || original, 'verification must not patch the live project');
        if (expected) {
            assert.equal(api.validateCodeQLRepairProof(actual.proof, project).valid, true);
            fs.writeFileSync(path.join(project, 'new-header.h'), '// changed dependency');
            assert.equal(api.validateCodeQLRepairProof(actual.proof, project).valid, false, 'new project inputs invalidate proof');
            fs.unlinkSync(path.join(project, 'new-header.h'));
            fs.appendFileSync(query, '\n// edited query');
            assert.equal(api.validateCodeQLRepairProof(actual.proof, project).valid, false, 'query edits invalidate proof');
            assert.equal(calls.filter(c => c.args[0] === 'database' && c.args[1] === 'create').length, 2);
            assert(calls.filter(c => c.args[0] === 'database').every(c => !c.args.includes(project)));
        }
        checks++;
    } finally { fs.rmSync(root, { recursive: true, force: true }); }
}
(async () => {
    await scenario(() => {}, true); // unchanged later finding shifts by one line
    await scenario(s => { s.patched = sarif([result('cpp/use-after-free', 5)]); }, false);
    await scenario(s => { s.baseline = sarif([]); }, false); // cannot reproduce original
    await scenario(s => { s.patched = sarif([result('cpp/other', 3)]); }, false); // new site of an existing rule
    await scenario(s => { s.patched = sarif([result('cpp/other', 7), result('cpp/other', 7)]); }, false); // multiplicity
    await scenario(s => { s.patched = sarif([result('cpp/other', 7, 'other.cpp')]); }, false);
    await scenario(s => { s.patched = { runs: [] }; }, false);
    await scenario(s => { s.patched.runs[0].results = null; }, false);
    await scenario(s => { s.patched.runs[0].invocations[0].executionSuccessful = false; }, false);
    await scenario(s => { s.patched.runs[0].tool.driver.rules = []; }, false);
    await scenario(s => { s.patched.runs[0].tool.driver.rules.pop(); }, false);
    await scenario(s => { s.patched = sarif([{ ruleId: 'cpp/other' }]); }, false);
    await scenario(s => { s.patched = sarif([result('cpp/other', 0)]); }, false);
    await scenario(s => { s.patched = sarif([result('cpp/other', 7, '../outside.cpp')]); }, false);
    await scenario(s => { s.fail = 'create'; }, false);
    await scenario(s => { s.fail = 'analyze'; }, false);
    await scenario(s => { s.stale = true; }, false);
    await scenario(s => { s.staleSource = true; }, false);
    await scenario(s => { s.mutate = () => { fs.writeFileSync(path.join(s.project, 'header.h'), 'changed'); }; }, false);
    await scenario(s => { s.mutate = () => fs.appendFileSync(s.query, '// changed'); }, false);
    await scenario(s => { s.mutateSnapshot = true; }, false);
    await scenario(s => { fs.unlinkSync(path.join(s.project, 'CMakeLists.txt')); }, false);
    console.log(`CodeQL repair: ${checks} scenarios passed.`);
})().catch(e => { console.error(e); process.exitCode = 1; });
