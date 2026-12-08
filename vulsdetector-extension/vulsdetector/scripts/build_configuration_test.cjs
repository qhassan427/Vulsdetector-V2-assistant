'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const {resolveBuildProfiles, prepareAnalysisInvocation} = require('../out/buildConfiguration');
const {compileCommandForFile, collectCompilerFacts} = require('../out/compilerFacts');
const {preprocessCommandFor} = require('../out/parseRecovery');
const root = fs.mkdtempSync(path.join(os.tmpdir(), 'vuls-build-profile-'));
const file = path.join(root, 'source with spaces.c');
fs.writeFileSync(file, 'int answer = VALUE;\n');
fs.mkdirSync(path.join(root, 'build'));
fs.mkdirSync(path.join(root, 'include files'));
const database = path.join(root, 'build/compile_commands.json');
const options = {roots: [root], workspaceTrusted: true};
const entry = (args, extra = {}) => ({directory: root, file, arguments: args, ...extra});
const write = entries => fs.writeFileSync(database, JSON.stringify(entries));
const has = (profile, code) => profile.issues.some(issue => issue.code === code);
let passed = 0;
async function check(name, fn) { await fn(); console.log(`PASS ${name}`); passed++; }
async function one(extra = {}) {return (await resolveBuildProfiles(file, {...options, ...extra})).find(profile => profile.selected);}
(async () => {
    await check('discovers build database and preserves context while stripping outputs', async () => {
        write([entry(['clang', '-c', '-Iinclude files', '-DVALUE=3', '-UOLD', '-std=c17', '-o', 'result.o', '-MMD', '-MF', 'result.d', file])]);
        const profile = await one();
        assert.equal(profile.origin, 'database');
        assert.equal(profile.driver, 'clang');
        assert.match(profile.databaseSha256, /^[a-f0-9]{64}$/);
        assert.ok(profile.analysisArgs.includes('-DVALUE=3'));
        assert.ok(profile.analysisArgs.includes('-UOLD'));
        assert.ok(profile.analysisArgs.includes('-std=c17'));
        assert.ok(profile.analysisArgs.includes('-I' + path.join(root, 'include files')));
        assert.ok(!profile.analysisArgs.includes('-MMD'));
        assert.ok(!profile.analysisArgs.includes('result.d'));
        const invocation = prepareAnalysisInvocation(profile, 'preprocess');
        assert.equal(invocation.shell, undefined);
        assert.equal(invocation.executable, profile.compiler);
        assert.ok(invocation.args.includes('-E'));
        assert.equal(invocation.args.at(-1), file);
    });
    await check('arguments override an unsafe command string', async () => {
        write([entry(['clang', '-DVALUE=1', file], {command: 'cmd /c malicious'})]);
        assert.ok((await one()).analysisArgs.includes('-DVALUE=1'));
    });
    await check('explicit relative and absolute database paths', async () => {
        const custom = path.join(root, 'custom.json');
        fs.renameSync(database, custom);
        for (const selectedPath of ['custom.json', custom]) {
            assert.equal((await one({compileDatabasePaths: [selectedPath]})).origin, 'database');
        }
        fs.renameSync(custom, database);
    });
    await check('multiple configurations have stable IDs and one disclosed default', async () => {
        write([entry(['clang', '-DVALUE=1', file], {configurationId: 'debug'}), entry(['clang', '-DVALUE=2', file], {configurationId: 'release'})]);
        const profiles = await resolveBuildProfiles(file, options);
        assert.equal(profiles.length, 2);
        assert.equal(profiles.filter(p => p.selected).length, 1);
        assert.ok(profiles.every(p => has(p, 'multiple-build-profiles')));
        const selected = await one({configurationIds: ['release']});
        assert.equal(selected.id, 'release');
        assert.ok(selected.analysisArgs.includes('-DVALUE=2'));
        const unselected = profiles.find(p => !p.selected);
        assert.equal(prepareAnalysisInvocation(unselected, 'syntax').code, 'configuration-not-selected');
    });
    await check('unknown selection cannot run a default profile', async () => {
        const profiles = await resolveBuildProfiles(file, {...options, configurationIds: ['does-not-exist']});
        assert.ok(profiles.every(p => !p.selected));
        assert.ok(profiles.every(p => has(p, 'configuration-not-found')));
    });
    await check('Windows command quoting preserves backslashes and spaces', async () => {
        write([{directory: root, file, command: `clang -DVALUE=1 -I"include files" -c "${file}" -o "output with spaces.o"`}]);
        const profile = await one({commandSyntax: 'windows'});
        assert.ok(profile.analysisArgs.includes('-I' + path.join(root, 'include files')));
        assert.equal(profile.analysisArgs.filter(arg => arg === file).length, 0);
        assert.ok(!profile.analysisArgs.some(arg => arg.includes('output with spaces')));
    });
    await check('shell wrappers, expansion and compound commands never run', async () => {
        for (const command of ['env VALUE=1 clang source.c', 'cmd /c clang source.c', 'clang source.c && echo unsafe', 'clang $(echo unsafe)', 'clang `echo unsafe`']) {
            write([{directory: root, file, command}]);
            const invocation = prepareAnalysisInvocation(await one(), 'syntax');
            assert.ok(invocation.code, command);
        }
    });
    await check('unsupported plugin/actions and extra inputs are blocked', async () => {
        for (const flag of ['-fplugin=evil.dll', '-Xclang', '-save-temps', '-Bmalicious', '-specs=evil.spec', '-Wl,evil', '-Wa,evil', '-Wp,-MD,evil.d', 'other.c']) {
            write([entry(['clang', flag, file])]);
            assert.ok(prepareAnalysisInvocation(await one(), 'syntax').code, flag);
        }
    });
    await check('an unrelated -o prefix is preserved rather than silently deleted', async () => {
        write([entry(['clang', '-objc-runtime=gcc', '-oa.o', file])]);
        const profile = await one();
        assert.ok(profile.analysisArgs.includes('-objc-runtime=gcc'));
        assert.ok(!profile.analysisArgs.includes('-oa.o'));
    });
    await check('GCC remains GCC; AST capability is explicit', async () => {
        write([entry(['gcc', '-DVALUE=1', file])]);
        const profile = await one();
        assert.equal(profile.driver, 'gcc');
        assert.ok(prepareAnalysisInvocation(profile, 'syntax').args.includes('-fsyntax-only'));
        assert.equal(prepareAnalysisInvocation(profile, 'ast').code, 'driver-mode-unsupported');
    });
    await check('clang-cl uses its own driver grammar', async () => {
        write([entry(['clang-cl', '/c', '/TC', '/DVALUE=1', '/Iinclude files', '/Fooutput.obj', file])]);
        const profile = await one();
        const invocation = prepareAnalysisInvocation(profile, 'preprocess');
        assert.equal(profile.driver, 'clang-cl');
        assert.ok(invocation.args.includes('/E'));
        assert.ok(!invocation.args.includes('-E'));
        assert.ok(!invocation.args.some(arg => arg.startsWith('/Fo')));
        assert.ok(prepareAnalysisInvocation(profile, 'ast').args.includes('/clang:-ast-dump=json'));
    });
    await check('MSVC does not receive GCC flags or AST switches', async () => {
        write([entry(['cl', '/TC', file])]);
        const profile = await one();
        assert.equal(profile.driver, 'msvc');
        assert.equal(prepareAnalysisInvocation(profile, 'ast').code, 'driver-mode-unsupported');
        assert.ok(has(profile, 'compiler-unavailable'));
    });
    await check('response files are expanded and hashed before invocation', async () => {
        fs.writeFileSync(path.join(root, 'context.rsp'), '-DVALUE=7 -I"include files" -o output.o');
        write([entry(['clang', '@context.rsp', file])]);
        const profile = await one();
        assert.ok(profile.analysisArgs.includes('-DVALUE=7'));
        assert.ok(profile.dependencies.some(dep => dep.kind === 'response-file' && /^[a-f0-9]{64}$/.test(dep.sha256)));
        assert.ok(!prepareAnalysisInvocation(profile, 'syntax').args.some(arg => arg.startsWith('@')));
    });
    await check('response files enforce boundaries, cycles, size and missing input', async () => {
        fs.writeFileSync(path.join(root, 'loop.rsp'), '@loop.rsp');
        fs.writeFileSync(path.join(root, 'large.rsp'), '-DVALUE=1 '.repeat(50));
        for (const response of ['@../outside.rsp', '@loop.rsp', '@missing.rsp', '@large.rsp']) {
            write([entry(['clang', response, file])]);
            const profile = await one({maxResponseBytes: 100});
            assert.ok(prepareAnalysisInvocation(profile, 'syntax').code, response);
        }
    });
    await check('forced/generated headers are read and hashed, never generated', async () => {
        const header = path.join(root, 'generated.h');
        fs.writeFileSync(header, '#define VALUE 9\n');
        write([entry(['clang', '-include', 'generated.h', file])]);
        const profile = await one();
        assert.ok(profile.dependencies.some(dep => dep.file === header && dep.sha256));
        assert.ok(profile.analysisArgs.includes(header));
        fs.unlinkSync(header);
        const missing = await one();
        assert.equal(missing.dependencyState, 'unknown');
        assert.equal(prepareAnalysisInvocation(missing, 'preprocess').code, 'build-dependency-missing');
        assert.equal(fs.existsSync(header), false);
    });
    await check('ambiguous header needs an explicit owner; owner context is retained', async () => {
        const header = path.join(root, 'api.h');
        fs.writeFileSync(header, 'int api;');
        write([entry(['clang', '-DVALUE=1', file])]);
        const [ambiguous] = await resolveBuildProfiles(header, options);
        assert.equal(prepareAnalysisInvocation(ambiguous, 'preprocess').code, 'header-language-unknown');
        const [owned] = await resolveBuildProfiles(header, {...options, owningTranslationUnits: {[header]: file}});
        assert.equal(owned.translationUnit, file);
        assert.equal(prepareAnalysisInvocation(owned, 'preprocess').args.at(-1), file);
    });
    await check('malformed and nonmatching databases remain visible limitations', async () => {
        fs.writeFileSync(database, '{invalid');
        assert.ok(has(await one(), 'build-database-invalid'));
        write([entry(['clang', file], {file: 'another.c'})]);
        assert.ok(has(await one(), 'build-file-not-found'));
        write([entry(['clang', 42, file])]);
        assert.ok(prepareAnalysisInvocation(await one(), 'syntax').code);
    });
    await check('untrusted workspaces and virtual URIs cannot invoke a compiler', async () => {
        write([entry(['clang', file])]);
        assert.equal(prepareAnalysisInvocation(await one({workspaceTrusted: false}), 'syntax').code, 'workspace-untrusted');
        const [virtual] = await resolveBuildProfiles('vscode-remote://host/a.c', options);
        assert.equal(prepareAnalysisInvocation(virtual, 'syntax').code, 'unsupported-filesystem');
    });
    await check('missing compiler and unknown drivers cannot be substituted', async () => {
        write([entry(['not-a-compiler', file])]);
        assert.equal(prepareAnalysisInvocation(await one(), 'syntax').code, 'compiler-driver-unsupported');
        write([entry([path.join(root, 'clang.exe'), file])]);
        assert.ok(prepareAnalysisInvocation(await one(), 'syntax').code);
    });
    await check('MSVC grammar rejects GNU context flags', async () => {
        for (const flags of [['-I', 'include files'], ['-D', 'VALUE=1'], ['-x', 'c'], ['-std=c17']]) {
            write([entry(['clang-cl', ...flags, file])]);
            assert.ok(has(await one(), 'build-argument-unsupported'), flags.join(' '));
        }
    });
    await check('forced includes follow cwd then declared include search directories', async () => {
        const header = path.join(root, 'include files', 'forced.h');
        fs.writeFileSync(header, '#define VALUE 8\n');
        write([entry(['clang', '-include', 'forced.h', '-Iinclude files', file])]);
        const profile = await one();
        assert.equal(has(profile, 'build-dependency-missing'), false);
        assert.ok(profile.analysisArgs.includes(header));
        assert.ok(profile.dependencies.some(dep => dep.file === header && dep.sha256));
    });
    await check('trust is checked again when preparing an invocation', async () => {
        write([entry(['clang', file])]);
        const profile = await one();
        assert.equal(prepareAnalysisInvocation({...profile, workspaceTrusted: false, issues: []}, 'syntax').code, 'workspace-untrusted');
    });
    await check('an owner does not make a missing or out-of-root header eligible', async () => {
        write([entry(['clang', file])]);
        const missing = path.join(root, 'missing.h');
        const [profile] = await resolveBuildProfiles(missing, {...options, owningTranslationUnits: {[missing]: file}});
        assert.ok(has(profile, 'source-unavailable'));
        const outside = path.join(path.dirname(root), 'outside.h');
        const [ineligible] = await resolveBuildProfiles(outside, {...options, owningTranslationUnits: {[outside]: file}});
        assert.ok(has(ineligible, 'build-file-outside-roots'));
    });
    await check('output-looking context and side-effect flags are not silently discarded', async () => {
        for (const flag of ['-object-file-name=metadata', '-offload-arch=native', '-opt-record-file=record.yaml']) {
            write([entry(['clang', flag, file])]);
            assert.ok(has(await one(), 'build-argument-unsupported'), flag);
        }
    });
    await check('cache wrappers require explicit authorization and direct compiler argv', async () => {
        write([entry(['ccache', 'clang', '-DVALUE=1', file])]);
        assert.ok(prepareAnalysisInvocation(await one(), 'syntax').code);
        const allowed = await one({allowedCacheWrappers: ['ccache']});
        assert.equal(allowed.driver, 'clang');
        assert.ok(prepareAnalysisInvocation(allowed, 'syntax').args);
        write([entry(['ccache', '--config-path=evil', 'clang', file])]);
        assert.ok(prepareAnalysisInvocation(await one({allowedCacheWrappers: ['ccache']}), 'syntax').code);
    });
    await check('database bytes and response nesting are bounded', async () => {
        write([entry(['clang', file])]);
        assert.ok(has(await one({maxDatabaseBytes: 2}), 'build-database-too-large'));
        fs.writeFileSync(path.join(root, 'outer.rsp'), '@inner.rsp');
        fs.writeFileSync(path.join(root, 'inner.rsp'), '-DVALUE=1');
        write([entry(['clang', '@outer.rsp', file])]);
        assert.ok(has(await one({maxResponseDepth: 1}), 'response-file-limit'));
    });
    await check('compatibility wrappers use the selected profile and explicit trust', async () => {
        write([entry(['clang', '-DVALUE=1', file], {configurationId: 'debug'}), entry(['clang', '-DVALUE=2', file], {configurationId: 'release'})]);
        const command = compileCommandForFile(file, root, {...options, configurationIds: ['release']});
        assert.equal(command.profile.id, 'release');
        assert.ok(command.args.includes('-DVALUE=2'));
        assert.equal(preprocessCommandFor(file, root), undefined);
        const preprocess = preprocessCommandFor(file, root, {...options, configurationIds: ['release']});
        assert.ok(preprocess.args.includes('-DVALUE=2'));
        assert.equal(preprocess.args.includes(path.dirname(file)), false, 'no extra include directory is injected');
        const untrusted = await collectCompilerFacts(file, root);
        assert.equal(untrusted.status, 'unavailable');
        assert.ok(untrusted.analysisIssues.some(issue => issue.code === 'workspace-untrusted'));
    });
    await check('compiler facts never substitute Clang for a GCC project', async () => {
        write([entry(['gcc', '-DVALUE=1', file])]);
        const unavailable = await collectCompilerFacts(file, root, undefined, false, undefined, options);
        assert.equal(unavailable.status, 'unavailable');
        assert.ok(unavailable.analysisIssues.some(issue => issue.code === 'driver-mode-unsupported'));
        const syntax = await collectCompilerFacts(file, root, undefined, true, undefined, options);
        assert.equal(syntax.status, 'syntax-only', syntax.diagnostics.join('\n'));
        assert.equal(syntax.frontend, 'gcc');
        assert.equal(syntax.commandSource, 'compile_commands');
        assert.deepEqual(syntax.arrays, []);
    });
    await check('missing database compiler cannot trigger automatic fallback', async () => {
        write([entry([path.join(root, 'missing', 'clang.exe'), '-DVALUE=1', file])]);
        const facts = await collectCompilerFacts(file, root, undefined, true, undefined, options);
        assert.equal(facts.status, 'unavailable');
        assert.ok(facts.analysisIssues.some(issue => issue.code === 'compiler-unavailable'));
    });
    await check('explicit selected configurations and generated dependency hashes', async () => {
        const generated = path.join(root, 'generated-config.h');
        fs.writeFileSync(generated, '#define GENERATED 1\n');
        const explicit = {explicitProfiles: [{id: 'named-user-context', compiler: 'clang', cwd: root, arguments: ['-DVALUE=1', '-UOLD', '--target=x86_64-w64-windows-gnu', '--sysroot=.'], language: 'c'}], requiredHeaders: [generated]};
        const first = await one(explicit);
        assert.equal(first.origin, 'explicit');
        assert.equal(first.id, 'named-user-context');
        assert.ok(first.analysisArgs.includes('--sysroot=' + root));
        assert.ok(first.analysisArgs.includes('--target=x86_64-w64-windows-gnu'));
        assert.equal(first.dependencies[0].kind, 'generated-header');
        fs.writeFileSync(generated, '#define GENERATED 2\n');
        const second = await one(explicit);
        assert.notEqual(first.dependencySha256, second.dependencySha256);
        assert.notEqual(first.dependencies[0].sha256, second.dependencies[0].sha256);
        assert.notEqual(second.dependencyState, 'complete');
    });
    await check('duplicate named configurations cannot silently pick different flags', async () => {
        write([entry(['clang', '-DVALUE=1', file], {configurationId: 'same'}), entry(['clang', '-DVALUE=2', file], {configurationId: 'same'})]);
        const profiles = await resolveBuildProfiles(file, {...options, configurationIds: ['same']});
        assert.ok(profiles.every(profile => has(profile, 'configuration-id-collision')));
        assert.ok(profiles.every(profile => prepareAnalysisInvocation(profile, 'preprocess').code));
    });
    await check('invalid build working directory is never substituted', async () => {
        write([entry(['clang', '-DVALUE=1', file], {directory: path.join(root, 'missing-build')})]);
        assert.ok(prepareAnalysisInvocation(await one(), 'preprocess').code);
    });
    await check('nested workspace roots resolve their own database and relative overrides', async () => {
        const second = path.join(root, 'second root');
        fs.mkdirSync(path.join(second, 'build'), {recursive: true});
        const secondFile = path.join(second, 'second.c');
        fs.writeFileSync(secondFile, 'int second = VALUE;');
        fs.writeFileSync(database, '{bad unrelated database');
        fs.writeFileSync(path.join(second, 'build/compile_commands.json'), JSON.stringify([{directory: second, file: secondFile, arguments: ['clang', '-DVALUE=2', secondFile]}]));
        for (const extra of [{}, {compileDatabasePaths: ['build/compile_commands.json']}]) {
            const [profile] = await resolveBuildProfiles(secondFile, {...options, roots: [root, second], ...extra});
            assert.equal(has(profile, 'build-database-invalid'), false);
            assert.equal(profile.cwd, second);
            assert.ok(profile.analysisArgs.includes('-DVALUE=2'));
            assert.ok(prepareAnalysisInvocation(profile, 'syntax').args);
        }
    });
    await check('C++ drivers retain their default language for a .c input', async () => {
        write([entry(['clang++', file])]);
        assert.equal((await one()).language, 'c++');
        assert.equal((await one({language: 'c'})).language, 'c');
        fs.unlinkSync(database);
        const fallback = await one({fallbackCompiler: 'g++'});
        assert.equal(fallback.language, 'c++');
        assert.ok(fallback.analysisArgs.includes('-std=c++17'));
    });
    await check('Microsoft fallback defaults use Microsoft standard switches', async () => {
        const profile = await one({fallbackCompiler: 'clang-cl'});
        assert.ok(profile.analysisArgs.includes('/std:c11'));
        assert.equal(has(profile, 'build-argument-unsupported'), false);
    });
    await check('declared header hashing rejects oversized files before reading contents', async () => {
        const large = path.join(root, 'large-header.h');
        fs.writeFileSync(large, '');
        fs.truncateSync(large, 17 * 1024 * 1024);
        const profile = await one({requiredHeaders: [large]});
        assert.ok(has(profile, 'build-dependency-limit'));
        assert.equal(profile.dependencyState, 'unknown');
        assert.ok(prepareAnalysisInvocation(profile, 'syntax').code);
    });
    console.log(`${passed} build configuration scenarios passed`);
})().catch(error => {console.error(error.stack); process.exitCode = 1;}).finally(() => {
    assert.equal(path.dirname(path.resolve(root)), path.resolve(os.tmpdir()));
    assert.ok(path.basename(root).startsWith('vuls-build-profile-'));
    fs.rmSync(root, {recursive: true, force: true});
});
