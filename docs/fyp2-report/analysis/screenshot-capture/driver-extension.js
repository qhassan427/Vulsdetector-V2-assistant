// Throwaway screenshot driver. SHOT_OUT = request folder, SHOT_MODE = kilo | repair.
const vscode = require('vscode'); const fs = require('fs'); const path = require('path');
const OUT = process.env.SHOT_OUT, MODE = process.env.SHOT_MODE;
const log = m => fs.appendFileSync(path.join(OUT, 'driver.log'), new Date().toISOString() + ' ' + m + '\n');
const sleep = ms => new Promise(r => setTimeout(r, ms));
async function ask(kind, name, arg, waitS = 120) { // hand a request to the PowerShell controller and wait for its answer
  fs.writeFileSync(path.join(OUT, kind + '-' + name), arg || '');
  for (let i = 0; i < waitS * 2; i++) { const d = path.join(OUT, 'done-' + kind + '-' + name); if (fs.existsSync(d)) { const r = fs.readFileSync(d, 'utf8'); log(kind + ' ' + name + ' -> ' + r); return r; } await sleep(500); }
  log('timeout ' + kind + ' ' + name); return 'timeout';
}
const shot = n => ask('shot', n);
const click = (n, label) => ask('click', n, label);
const waitFor = (n, label, s) => ask('wait', n, label, s);
const scrollTo = (n, label) => ask('scroll', n, label);
const theme = t => vscode.workspace.getConfiguration().update('workbench.colorTheme', t, vscode.ConfigurationTarget.Global);
async function settle(file, minMs) { // wait until the diagnostic count stops changing
  const t0 = Date.now(); let last = -1, stable = 0;
  for (let i = 0; i < 600; i++) { await sleep(1000); const n = vscode.languages.getDiagnostics(file).length;
    if (n > 0 && n === last) { stable++; } else { stable = 0; } last = n; if (stable >= 10 && Date.now() - t0 > minMs) { break; } }
  log('diagnostics ' + last); return last;
}
async function kilo(ws) {
  const file = vscode.Uri.file(path.join(ws, 'kilo.c'));
  const doc = await vscode.workspace.openTextDocument(file); await vscode.window.showTextDocument(doc);
  log('repo scan start');
  const p = vscode.commands.executeCommand('vulsdetector.scanRepository').then(() => log('repo scan resolved'), e => log('repo scan err ' + e));
  await settle(file, 30000); await Promise.race([p, sleep(120000)]); await sleep(6000);
  await vscode.commands.executeCommand('workbench.action.closeSidebar'); await vscode.commands.executeCommand('workbench.action.closePanel');
  await vscode.commands.executeCommand('workbench.action.focusSecondEditorGroup'); await sleep(500);
  await vscode.commands.executeCommand('workbench.action.toggleMaximizeEditorGroup').then(() => 0, e => log('max err ' + e)); await sleep(3000);
  await shot('repo');
  await vscode.commands.executeCommand('workbench.action.toggleMaximizeEditorGroup').then(() => 0, () => 0);
  await vscode.commands.executeCommand('workbench.action.closeAllEditors'); await sleep(1000);
  const ed = await vscode.window.showTextDocument(doc, { viewColumn: vscode.ViewColumn.One }); await sleep(1500);
  const focus = new vscode.Position(558, 0); ed.selection = new vscode.Selection(focus, focus); ed.revealRange(new vscode.Range(548, 0, 568, 0), vscode.TextEditorRevealType.InCenter);
  vscode.commands.executeCommand('vulsdetector.showProofTrail').then(() => log('trail resolved'), e => log('trail err ' + e));
  await sleep(3000); await shot('trail-list');
  await vscode.commands.executeCommand('workbench.action.closeQuickOpen'); await sleep(800);
  for (let k = 0; k < 2; k++) { await vscode.commands.executeCommand('vulsdetector.nextProofTrailStep').then(() => 0, e => log('next err ' + e)); await sleep(1200); }
  ed.revealRange(new vscode.Range(548, 0, 568, 0), vscode.TextEditorRevealType.InCenter); await sleep(1000);
  await shot('trail-step');
  await vscode.commands.executeCommand('vulsdetector.clearProofTrail').then(() => 0, () => 0);
  await vscode.workspace.getConfiguration('vulsdetector').update('enableMcpBridge', true, vscode.ConfigurationTarget.Global);
  await sleep(4000);
  const all = await vscode.commands.getCommands(true);
  const listCmd = ['workbench.mcp.listServer', 'workbench.mcp.listServers'].find(c => all.includes(c)); log('list command ' + listCmd);
  if (listCmd) { vscode.commands.executeCommand(listCmd).then(() => 0, e => log('list err ' + e)); await sleep(3000); await shot('mcp-list'); }
  await vscode.workspace.getConfiguration('vulsdetector').update('enableMcpBridge', undefined, vscode.ConfigurationTarget.Global);
}
async function repair(ws) {
  await theme('Dark 2026'); await sleep(1500);
  const file = vscode.Uri.file(path.join(ws, 'main.cpp'));
  const doc = await vscode.workspace.openTextDocument(file); await vscode.window.showTextDocument(doc);
  log('scan start');
  const p = vscode.commands.executeCommand('vulsdetector.scanFile').then(() => log('scan resolved'), e => log('scan err ' + e));
  await Promise.race([p, sleep(600000)]); await settle(file, 0); await sleep(4000);
  log('diags ' + JSON.stringify(vscode.languages.getDiagnostics(file).map(d => [d.source, d.code && (d.code.value || d.code), d.range.start.line])));
  await vscode.commands.executeCommand('workbench.action.closeSidebar');
  await click('list', '1 Alerts ranked'); await sleep(2000);
  await click('evidence', 'Show the evidence'); await sleep(2500);
  await shot('evidence');
  await theme('Light 2026'); await sleep(2500);
  await click('explain', 'Explain & fix');
  await waitFor('verifybtn', 'Verify fix', 300); await sleep(1500);
  await click('verify', 'Verify fix');
  await waitFor('apply', 'Apply verified fix', 600); await sleep(2500);
  await vscode.commands.executeCommand('notifications.clearAll').then(() => 0, () => 0);
  await scrollTo('certified', 'Apply verified fix'); await sleep(1500);
  await shot('certified');
  await vscode.commands.executeCommand('notifications.clearAll').then(() => 0, () => 0);
  await click('apply', 'Apply verified fix'); await sleep(8000);
  await shot('applied');
}
exports.activate = async () => {
  if (!OUT) { return; }
  try { await sleep(7000); await vscode.commands.executeCommand('workbench.action.closeAuxiliaryBar').then(() => 0, () => 0);
    const ws = vscode.workspace.workspaceFolders[0].uri.fsPath;
    if (MODE === 'kilo') { await kilo(ws); } else { await repair(ws); }
  } catch (e) { log('error ' + (e && e.stack || e)); }
  fs.writeFileSync(path.join(OUT, 'finished'), '');
};
