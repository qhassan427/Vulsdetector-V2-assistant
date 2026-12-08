import sys
import re

content = open('vulsdetector/src/extension.ts', 'r', encoding='utf-8').read()

# 1. Remove duplicate import * as os from 'os';
content = content.replace("import * as os from 'os';\n\nfunction generateCustomCodeQLModelsSync", "function generateCustomCodeQLModelsSync")

# 2. Fix runRepoCodeQL usage at line 5820
# Let's see what is calling runRepoCodeQL
import json

def fix_runRepoCodeQL_call(match):
    return "const repoResult = await runRepoCodeQL(repoPath, dbPath, files, config);\n            allFindings = repoResult.findings;\n            codeqlProfile = repoResult.profile;"

content = re.sub(r'allFindings\s*=\s*await\s+runRepoCodeQL\s*\(\s*repoPath\s*,\s*dbPath\s*,\s*files\s*,\s*config\s*\)\s*;', fix_runRepoCodeQL_call, content)


# 3. Fix extraction metrics in HTML generation
# I need to see line 4275
# Let's just find "buildMethod"
def fix_metrics_html(match):
    return """<div class="metrics-grid">
                        <div class="metric-box">
                            <div class="metric-value">${extraction.capturedTranslationUnits?.length || 0}/${extraction.discoveredTranslationUnits?.length || '?'}</div>
                            <div class="metric-label">Source Files Extracted</div>
                        </div>
                        <div class="metric-box">
                            <div class="metric-value">${extraction.extractedHeaders?.length || 0}</div>
                            <div class="metric-label">Headers Extracted</div>
                        </div>
                        <div class="metric-box">
                            <div class="metric-value">${extraction.coverageStatus}</div>
                            <div class="metric-label">Coverage Status</div>
                        </div>
                        <div class="metric-box">
                            <div class="metric-value">${extraction.compileCommandsFailed?.length || 0}</div>
                            <div class="metric-label">Failed Compilations</div>
                        </div>
                    </div>"""

# Wait, I don't know the exact HTML structure at line 4275.
open('vulsdetector/fix_ts_errors.py', 'w', encoding='utf-8').write("pass")

