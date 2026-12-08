'use strict';
const assert = require('assert');
const fs = require('fs');
const path = require('path');

const css = fs.readFileSync(path.join(__dirname, '..', 'src', 'report', 'client', 'styles.css'), 'utf8');
let passed = 0;
function check(name, fn) { fn(); console.log('  ok  ', name); passed++; }
function rule(selector, source = css) {
    const escaped = selector.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const match = source.match(new RegExp(`${escaped}\\s*\\{([^}]+)\\}`));
    assert.ok(match, `missing CSS rule for ${selector}`);
    return match[1];
}
function narrowRules() {
    const start = css.indexOf('@media (max-width: 520px)');
    const end = css.indexOf('/* Facet section headers', start);
    assert.ok(start >= 0 && end > start, 'missing narrow-panel media query');
    return css.slice(start, end);
}

console.log('report responsive layout');
check('the document and measured root are clamped to the webview width', () => {
    assert.match(css, /html,\s*body\s*\{[^}]*max-width:\s*100%[^}]*overflow:\s*hidden/);
    const root = rule('#root');
    assert.match(root, /width:\s*100%/);
    assert.match(root, /box-sizing:\s*border-box/);
});
check('the overview includes its padding within the available width', () => {
    const overview = rule('.overview');
    assert.match(overview, /width:\s*100%/);
    assert.match(overview, /box-sizing:\s*border-box/);
});
check('expanded detail uses border-box sizing inside its 100% flex basis', () => {
    const detail = rule('.card-detail');
    assert.match(detail, /flex:\s*0\s+0\s+100%/);
    assert.match(detail, /box-sizing:\s*border-box/);
    assert.match(detail, /max-width:\s*100%/);
});
check('source evidence cannot exceed the expanded card width', () => {
    const source = rule('.card-detail .source');
    assert.match(source, /max-width:\s*100%/);
    assert.match(source, /box-sizing:\s*border-box/);
});
check('narrow panels wrap source evidence instead of creating a horizontal viewport', () => {
    const source = rule('.card-detail .source', narrowRules());
    assert.match(source, /white-space:\s*pre-wrap/);
    assert.match(source, /overflow-wrap:\s*anywhere/);
    assert.match(source, /overflow-x:\s*hidden/);
});
check('narrow cards allow their header and text rows to shrink', () => {
    const media = narrowRules();
    assert.match(rule('.card > header', media), /max-width:\s*100%/);
    assert.match(media, /\.card-headline,\s*\.card-why\s*\{[^}]*flex-basis:\s*calc\(100%\s*-\s*2rem\)/);
});

console.log(`\n${passed} passed`);
