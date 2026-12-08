import sys

content = open('vulsdetector/src/extension.ts', 'r', encoding='utf-8').read()
bad_block = """        const { stdout } = await execFileAsync(pythonPath, [scriptPath, inputPath], {
            timeout: timeoutMs,
            maxBuffer: 1024 * 1024 * 10
        '#include <stdlib.h>',
        '#include <string.h>',"""

good_block = """        const { stdout } = await execFileAsync(pythonPath, [scriptPath, inputPath], {
            timeout: timeoutMs,
            maxBuffer: 1024 * 1024 * 10
        });
        const parsed = JSON.parse(stdout.trim()) as { results?: HfClassifierResult[]; error?: string };
        if (parsed.error) {
            throw new Error(parsed.error);
        }
        for (const result of parsed.results || []) {
            decisions.set(result.index, result);
        }
        return decisions;
    } catch (e: any) {
        throw new Error(`HuggingFace classifier failed: ${e.message || e}`);
    } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
}

// Ollama: Explain
function compactCode(code: string): string {
    return code.replace(/\s+/g, ' ').trim();
}

function stripCommentsAndStrings(code: string): string {
    return code
        .replace(/\/\*[\s\S]*?\*\//g, '')       // Remove /*...*/ comments
        .replace(/\/\/.*/g, '')                 // Remove //... comments
        .replace(/"(?:[^"\\]|\\.)*"/g, '""');   // Replace "..." with ""
}

function getCompilePreamble(filePath: string): string {
    const fallbackIncludes = [
        '#include <stddef.h>',
        '#include <stdint.h>',
        '#include <stdio.h>',
        '#include <stdlib.h>',
        '#include <string.h>',"""

new_content = content.replace(bad_block, good_block)

if new_content == content:
    print('No changes made!')
    sys.exit(1)

open('vulsdetector/src/extension.ts', 'w', encoding='utf-8').write(new_content)
print('Fixed successfully!')
