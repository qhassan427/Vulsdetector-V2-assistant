'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const {createHash} = require('node:crypto');
const {execFileSync} = require('node:child_process');
const {resolveBuildProfiles, prepareAnalysisInvocation} = require('../out/buildConfiguration');
const {collectCompilerFacts} = require('../out/compilerFacts');
const root = fs.mkdtempSync(path.join(os.tmpdir(), 'vuls-build-smoke-'));
const source = path.join(root, 'profile source.c');
fs.mkdirSync(path.join(root, 'include files'));
fs.copyFileSync(path.join(__dirname, 'fixtures/build-config/profile.c'), source);
fs.copyFileSync(path.join(__dirname, 'fixtures/build-config/forced.h'), path.join(root, 'include files/forced.h'));
const receipts = [];
function snapshot(dir) {
    return fs.readdirSync(dir, {withFileTypes: true}).flatMap(entry => {
        const file = path.join(dir, entry.name);
        return entry.isDirectory() ? snapshot(file) : [[path.relative(root, file), createHash('sha256').update(fs.readFileSync(file)).digest('hex')]];
    }).sort((a,b) => a[0].localeCompare(b[0]));
}
(async () => {
    for (const compiler of ['clang', 'clang++', 'gcc', 'g++', 'clang-cl', 'cl']) {
        const microsoft = compiler === 'clang-cl' || compiler === 'cl';
        fs.writeFileSync(path.join(root, 'context.rsp'), microsoft
            ? '/DPROFILE_COUNT=4 /FIforced.h /I"include files" /Foresult.obj'
            : '-DPROFILE_COUNT=4 -include forced.h -I"include files" -o result.o -MMD -MF result.d');
        const options = {roots: [root], workspaceTrusted: true, explicitProfiles: [{id: compiler, compiler, cwd: root, arguments: ['@context.rsp']}]};
        const [profile] = await resolveBuildProfiles(source, options);
        if (profile.issues.some(issue => issue.code === 'compiler-unavailable')) {
            receipts.push({compiler, status: 'skipped', reason: 'compiler-unavailable'});
            console.log(`SKIP ${compiler}: not installed on PATH`); continue;
        }
        const version = execFileSync(profile.compiler, microsoft && compiler === 'cl' ? ['/Bv'] : ['--version'], {encoding: 'utf8', timeout: 10000, windowsHide: true}).split(/\r?\n/)[0];
        const before = snapshot(root);
        const modes = profile.driver === 'clang' || profile.driver === 'clang-cl' ? ['preprocess', 'syntax', 'ast'] : ['preprocess', 'syntax'];
        const observations = [];
        for (const mode of modes) {
            const invocation = prepareAnalysisInvocation(profile, mode);
            assert.ok(!invocation.code, JSON.stringify(invocation));
            const output = execFileSync(invocation.executable, invocation.args, {cwd: invocation.cwd, encoding: 'utf8', timeout: 30000, windowsHide: true, maxBuffer: 12 * 1024 * 1024});
            if (mode === 'preprocess') {
                assert.match(output, /build_profile_values\[4\]/);
                assert.match(output, /return 7/);
                assert.match(output, /#(?:line)?\s+\d+\s+"/, 'preprocessing retains source line markers');
                if (profile.language === 'c++') { assert.match(output, /using ProfileValue = int/); }
            }
            if (mode === 'ast') { assert.equal(JSON.parse(output).kind, 'TranslationUnitDecl'); }
            observations.push({mode, exit: 0, args: invocation.args, cwd: invocation.cwd});
        }
        if (profile.driver === 'clang' || profile.driver === 'clang-cl') {
            const bundle = await collectCompilerFacts(source, root, undefined, false, undefined, options);
            assert.equal(bundle.status, 'verified', bundle.diagnostics.join('\n'));
            assert.ok(bundle.arrays.some(array => array.name === 'build_profile_values' && array.elementCount === 4));
            assert.ok(bundle.recordLayouts.some(record => record.name === 'ProfileRecord' && record.byteSize === 8));
            observations.push({mode: 'compiler-facts', exit: 0});
        }
        assert.deepEqual(snapshot(root), before, 'analysis must not create object/dependency/output files');
        receipts.push({compiler, executable: profile.compiler, version, status: 'passed', driver: profile.driver,
            profileId: profile.id, dependencyState: profile.dependencyState, dependencies: profile.dependencies,
            observations, noOutputArtifacts: true});
        console.log(`PASS ${compiler}: ${modes.join(', ')}; forced include and response context; no output artifacts`);
    }
    if (process.argv[2]) {
        const destination = path.resolve(process.argv[2]);
        fs.mkdirSync(path.dirname(destination), {recursive: true});
        fs.writeFileSync(destination, JSON.stringify({createdAt: new Date().toISOString(), receipts}, null, 2));
    }
    assert.ok(receipts.some(receipt => receipt.status === 'passed'), 'no installed driver was exercised');
})().catch(error => {console.error(error.stack); process.exitCode = 1;}).finally(() => {
    assert.equal(path.dirname(path.resolve(root)), path.resolve(os.tmpdir()));
    assert.ok(path.basename(root).startsWith('vuls-build-smoke-'));
    fs.rmSync(root, {recursive: true, force: true});
});
