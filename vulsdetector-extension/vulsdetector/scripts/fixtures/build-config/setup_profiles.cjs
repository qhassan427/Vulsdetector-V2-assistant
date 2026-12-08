'use strict';
const {BUILD_CONFIGURATION_ISSUE_CODES} = require('../../../out/buildConfiguration');
const base = {
    id: 'fixture-unavailable', file: '/example/source.c', compiler: '/example/missing/clang', driver: 'clang',
    cwd: '/example', analysisArgs: [], origin: 'database', dependencyState: 'unknown', dependencies: [],
    dependencySha256: 'unknown', selected: true, workspaceTrusted: false, language: 'c'
};
// Presentation fixtures only. These intentionally cannot authorize a process.
const cases = BUILD_CONFIGURATION_ISSUE_CODES.map(code => ({
    code, profiles: [{...base, issues: [{code, file: base.file, message: `Fixture: ${code}`}]}],
    issues: [{code, file: base.file, message: `Fixture: ${code}`}]
}));
module.exports = {codes: [...BUILD_CONFIGURATION_ISSUE_CODES], cases};
