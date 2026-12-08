'use strict';
// Real browser DOM test. Point PLAYWRIGHT_PACKAGE_PATH at an installed Playwright
// package if it is not available through ordinary Node resolution.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const ts = require('typescript');
const {chromium} = require(process.env.PLAYWRIGHT_PACKAGE_PATH || 'playwright');
const {makeCoverageFixture} = require('./fixtures/coverage_campaign.cjs');
const {buildReportModel} = require('../out/report/reportViewModel');
const campaign = makeCoverageFixture('partial');
campaign.outcomes[0].issues = Array.from({length: 125}, (_, i) => ({
    code: 'probe', file: '/fixture/a.c', message: `Issue ${i + 1}: <img src=x onerror="window.injected=true"> 日本語`
}));
const model = buildReportModel([], {campaign, semgrepCount: 0, cppcheckStatus: 'disabled', cppcheckCount: 0, cppcheckAdditionalCount: 0, codeqlStatus: 'disabled', codeqlCount: 0, codeqlAdditionalCount: 0, rankingLabel: 'fixture', explainerLabel: 'disabled'}, '125 issues', undefined, 'probe');
function legacyHtml() {
    // Execute the actual compiled host template. VS Code configuration and the
    // unrelated dashboard are boundaries; coverage markup, CSP and scripts are real.
    const source = ts.createSourceFile('extension.js', fs.readFileSync(path.join(__dirname, '../out/extension.js'), 'utf8'), ts.ScriptTarget.Latest, true);
    const template = source.statements.find(node => ts.isFunctionDeclaration(node) && node.name?.text === 'getWebviewContent');
    assert.ok(template, 'compiled legacy template exists');
    const sandbox = {fs, path, crypto: require('node:crypto'), __dirname: path.join(__dirname, '../out'),
        vscode: {workspace: {getConfiguration: () => ({get: (_key, fallback) => fallback})}},
        reportRender_1: require('../out/reportRender'), scanOutcome_1: require('../out/scanOutcome'), renderScanDashboard: () => ''};
    return vm.runInNewContext(`${template.getText(source)}; getWebviewContent([], summary);`, {...sandbox, summary: model.summary});
}
async function publish(page) {
    await page.evaluate(model => window.dispatchEvent(new MessageEvent('message', {data: {type: 'report/model', model}})), model);
}
(async () => {
    const browser = await chromium.launch({
        ...(process.env.COVERAGE_BROWSER_EXECUTABLE_PATH
            ? {executablePath: process.env.COVERAGE_BROWSER_EXECUTABLE_PATH}
            : {channel: process.env.COVERAGE_BROWSER_CHANNEL || 'msedge'}),
        headless: true
    });
    try {
        const page = await browser.newPage();
        await page.setContent('<div id="root"></div>');
        await page.evaluate(() => {
            window.sent = [];
            window.acquireVsCodeApi = () => ({postMessage(message) {window.sent.push(message);}, getState() {}, setState(state) {window.saved = state;}});
        });
        await page.addScriptTag({content: fs.readFileSync(path.join(__dirname, '../dist/reportClient.js'), 'utf8')});
        await publish(page);
        assert.equal(await page.locator('.coverage-disclosure-btn, .coverage-stat, .coverage-issue-row').count(), 0,
            'the removed detailed section must not return in the new overview');
        assert.match(await page.locator('[role="status"]').textContent(), /Results are incomplete/);
        await page.locator('.btn-export').focus();
        await page.keyboard.press('Enter');
        assert.match(await page.evaluate(() => JSON.stringify(window.sent)), /export/,
            'export remains keyboard accessible after removing coverage controls');
        await publish(page);
        assert.match(await page.locator('[role="status"]').textContent(), /Results are incomplete/);
        assert.equal(await page.locator('.overview img').count(), 0);
        assert.equal(await page.evaluate(() => window.injected === true), false);
        const completeModel = buildReportModel([], {...model.summary, campaign: makeCoverageFixture('complete')}, 'complete', undefined, 'complete');
        await page.evaluate(model => window.dispatchEvent(new MessageEvent('message', {data: {type: 'report/model', model}})), completeModel);
        assert.equal(await page.locator('[role="status"]').count(), 0, 'a complete scan must clear the warning');
        await publish(page);
        const saved = await page.evaluate(() => window.saved);
        const reloaded = await browser.newPage();
        await reloaded.setContent('<div id="root"></div>');
        await reloaded.evaluate(saved => {window.acquireVsCodeApi = () => ({postMessage() {}, getState: () => saved, setState() {}});}, saved);
        await reloaded.addScriptTag({content: fs.readFileSync(path.join(__dirname, '../dist/reportClient.js'), 'utf8')});
        await publish(reloaded);
        assert.equal(await reloaded.locator('.coverage-disclosure-btn, .coverage-issue-row').count(), 0);
        assert.match(await reloaded.locator('[role="status"]').textContent(), /Results are incomplete/);
        const receiptCampaign = makeCoverageFixture('complete');
        receiptCampaign.persistedReceiptPath = '.vulsdetector-reports/scan-coverage-receipt.json';
        const receiptModel = buildReportModel([], {...model.summary, campaign: receiptCampaign}, 'complete-receipt', undefined, 'complete-receipt');
        await page.evaluate(model => window.dispatchEvent(new MessageEvent('message', {data: {type: 'report/model', model}})), receiptModel);
        assert.match(await page.locator('.overview').textContent(), /\.vulsdetector-reports\/scan-coverage-receipt\.json/);
        assert.equal(await page.locator('[role="status"]').count(), 0);
        const receiptErrCampaign = makeCoverageFixture('complete');
        receiptErrCampaign.persistedReceiptError = 'simulated disk full';
        const receiptErrModel = buildReportModel([], {...model.summary, campaign: receiptErrCampaign}, 'complete-receipt-err', undefined, 'complete-receipt-err');
        await page.evaluate(model => window.dispatchEvent(new MessageEvent('message', {data: {type: 'report/model', model}})), receiptErrModel);
        assert.match(await page.locator('[role="status"]').textContent(), /simulated disk full/);
        console.log('PASS new overview: compact incomplete warning, complete-state clearing, receipt surfacing, keyboard export, refresh and reload');
        const legacy = await browser.newPage();
        const errors = [];
        legacy.on('pageerror', error => errors.push(error.message));
        await legacy.evaluate(() => {window.acquireVsCodeApi = () => ({postMessage() {}, getState() {}, setState(state) {window.saved = state;}});});
        const html = legacyHtml();
        assert.doesNotMatch(html, /No vulnerabilities detected/);
        await legacy.setContent(html);
        await legacy.locator('.coverage-disclosure-btn').focus();
        await legacy.keyboard.press('Enter');
        assert.equal(await legacy.locator('.coverage-disclosure-region').evaluate(el => el.hidden), false);
        await legacy.locator('.coverage-show-more-btn').click();
        assert.equal(await legacy.locator('.coverage-issue-row').count(), 100);
        await legacy.evaluate(summaryHtml => window.dispatchEvent(new MessageEvent('message', {data: {command: 'findingUpdated', summaryHtml}})), require('../out/reportRender').renderSummaryBreakdown([], model.summary));
        assert.equal(await legacy.locator('.coverage-issue-row').count(), 100);
        assert.equal(await legacy.locator('.coverage-disclosure-btn').getAttribute('aria-expanded'), 'true');
        await legacy.locator('.coverage-show-more-btn').click();
        assert.equal(await legacy.locator('.coverage-issue-row').count(), 125);
        assert.equal(await legacy.locator('.coverage-issue-row img').count(), 0);
        assert.equal(await legacy.evaluate(() => window.injected === true), false);
        assert.deepEqual(errors, []);
        const legacyState = await legacy.evaluate(() => window.saved);
        const reloadedLegacy = await browser.newPage();
        await reloadedLegacy.evaluate(saved => {window.acquireVsCodeApi = () => ({postMessage() {}, getState: () => saved, setState() {}});}, legacyState);
        await reloadedLegacy.setContent(html);
        assert.equal(await reloadedLegacy.locator('.coverage-issue-row').count(), 125);
        assert.equal(await reloadedLegacy.locator('.coverage-disclosure-btn').getAttribute('aria-expanded'), 'true');
        console.log('PASS legacy: real host template and nonce CSP, keyboard disclosure, pagination, summary refresh and escaping');
    } finally { await browser.close(); }
})().catch(error => {console.error(error.message); process.exitCode = 1;});
