const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const modulePath = path.resolve(__dirname, '../out/cppcheckProject.js');
assert.ok(fs.existsSync(modulePath), 'compile src/cppcheckProject.ts before running this test');
const { planCppcheckProject } = require(modulePath);

const root = fs.mkdtempSync(path.join(os.tmpdir(), 'vd-cppcheck-project-'));
const sourceA = path.join(root, 'src', 'a.c');
const sourceB = path.join(root, 'src', 'b.cpp');
const writeDatabase = (file, entries) => {
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, JSON.stringify(entries));
};

try {
    const configuredOne = path.join(root, 'config', 'one.json');
    const configuredTwo = path.join(root, 'config', 'two.json');
    const argsEntry = {
        directory: '..',
        file: 'src/a.c',
        arguments: ['clang', '-DVALUE=1', 'src/a.c'],
        output: 'obj/a.o'
    };
    writeDatabase(configuredOne, [
        argsEntry,
        { directory: '..', file: 'other/a.c', arguments: ['clang', 'other/a.c'] },
        { directory: '..', file: 'src/b.cpp', arguments: [''] }
    ]);
    writeDatabase(configuredTwo, [
        { output: 'obj/a.o', arguments: ['clang', '-DVALUE=1', 'src/a.c'], file: sourceA, directory: root },
        { directory: root, file: sourceA, command: 'clang -DVALUE=2 src/a.c' }
    ]);

    const configured = planCppcheckProject(root, ['config/one.json', 'config/two.json'], [sourceA, sourceB]);
    assert.deepEqual(configured.projectFiles, [sourceA]);
    assert.deepEqual(configured.fallbackFiles, [sourceB]);
    assert.equal(configured.entries.length, 2, 'drop exact rows while retaining distinct compile configurations');
    assert.deepEqual(configured.entries[0], {
        directory: root,
        file: sourceA,
        arguments: ['clang', '-DVALUE=1', 'src/a.c'],
        output: 'obj/a.o'
    });
    assert.equal(configured.entries[1].command, 'clang -DVALUE=2 src/a.c');
    assert.equal(configured.entries[1].directory, root);
    assert.equal(configured.entries[1].file, sourceA);

    writeDatabase(path.join(root, 'compile_commands.json'), [
        { directory: root, file: sourceA, arguments: ['clang', sourceA] }
    ]);
    writeDatabase(path.join(root, 'build', 'compile_commands.json'), [
        { directory: path.join(root, 'build'), file: '../src/b.cpp', command: 'clang++ ../src/b.cpp' }
    ]);
    const automatic = planCppcheckProject(root, [], [sourceA, sourceB]);
    assert.deepEqual(automatic.projectFiles, [sourceA, sourceB]);
    assert.deepEqual(automatic.fallbackFiles, []);
    assert.equal(automatic.entries.length, 2);
    assert.equal(automatic.entries[1].file, sourceB);
    assert.equal(automatic.entries[1].directory, path.join(root, 'build'));

    const malformed = path.join(root, 'malformed.json');
    fs.writeFileSync(malformed, '[');
    const malformedPlan = planCppcheckProject(root, ['malformed.json'], [sourceA, sourceB]);
    assert.deepEqual(malformedPlan.entries, []);
    assert.deepEqual(malformedPlan.projectFiles, []);
    assert.deepEqual(malformedPlan.fallbackFiles, [sourceA, sourceB]);

    const oversized = path.join(root, 'oversized.json');
    fs.writeFileSync(oversized, '');
    fs.truncateSync(oversized, 16 * 1024 * 1024 + 1);
    const oversizedPlan = planCppcheckProject(root, ['oversized.json'], [sourceA, sourceB]);
    assert.deepEqual(oversizedPlan.entries, []);
    assert.deepEqual(oversizedPlan.fallbackFiles, [sourceA, sourceB]);
} finally {
    fs.rmSync(root, { recursive: true, force: true });
}

console.log('cppcheck project planner tests passed');
