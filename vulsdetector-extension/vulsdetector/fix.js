const fs = require('fs');
let text = fs.readFileSync('src/extension.ts', 'utf8');

const regex = /try\s*\{\s*await execFileAsync\(normalizeConfiguredExecutable\(codeqlCommand\),\s*args,\s*\{\s*cwd:\s*rootPath,\s*encoding:\s*'utf8',\s*timeout:\s*600000,\s*maxBuffer:\s*20\s*\*\s*1024\s*\*\s*1024,\s*windowsHide:\s*true\s*\}\);\s*\}\s*\}/;

const replacement = `try {
        await execFileAsync(normalizeConfiguredExecutable(codeqlCommand), args, {
            cwd: rootPath,
            encoding: 'utf8',
            timeout: 600000,
            maxBuffer: 20 * 1024 * 1024,
            windowsHide: true
        });
        
        const summaryPath = path.join(rootPath, '.vulsdetector-build', 'build-summary.json');
        if (fs.existsSync(summaryPath)) {
            try {
                const summary = JSON.parse(fs.readFileSync(summaryPath, 'utf8'));
                codeqlExtractionMetrics.set(rootPath, summary);
                console.log(\`Parsed CodeQL auto-build metrics: \${summary.extracted}/\${summary.total} files extracted\`);
            } catch (e) {
                console.error('Failed to parse build-summary.json', e);
            }
        }
        
        return fs.existsSync(dbPath) ? dbPath : null;
    } catch (e: any) {
        console.error('Repo CodeQL database create failed:', e.message);
        if (e.stderr) { console.error('stderr:', e.stderr); }
        vscode.window.showWarningMessage(\`VulsDetector: Repo CodeQL database build failed. \${String(e.message || e).slice(0, 180)}\`);
        return null;
    }
}`;

if (regex.test(text)) {
    console.log("Found block! Replacing.");
    text = text.replace(regex, replacement);
    fs.writeFileSync('src/extension.ts', text, 'utf8');
} else {
    console.log("Could not find the target block.");
}
