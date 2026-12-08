'use strict';
const assert = require('node:assert/strict');
const { buildSuggestedFixPreview } = require('../out/report/suggestedFixPreview.js');

const source = 'void read() {\r\n    delete value;\r\n    return *value;\r\n}\r\n';
const preview = buildSuggestedFixPreview(
    source,
    '    delete value;\n    return *value;',
    '    int result = *value;\n    delete value;\n    return result;'
);
assert.equal(preview.ok, true);
assert.equal(preview.content, 'void read() {\n    int result = *value;\n    delete value;\n    return result;\n}\n');
assert.equal(source.includes('int result'), false, 'preview construction must not mutate the source');

assert.match(buildSuggestedFixPreview(source, 'missing snippet', 'replacement').error, /no longer matches/);
assert.match(buildSuggestedFixPreview('x\nx\n', 'x', 'y').error, /multiple locations/);
assert.match(buildSuggestedFixPreview(source, '    return *value;', '   ').error, /replacement code/);
console.log('suggested fix preview tests passed');
