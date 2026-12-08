// Repo/build-command construction: probing a workspace for a CodeQL-buildable
// command (build-codeql.ps1 / CMakeLists.txt / Makefile), shell-quoting for
// cmd.exe and PowerShell, and the path-classification helpers used to decide
// which repo files are compilable sources, headers, or should be skipped
// entirely (vendor/test/demo noise). Extracted from extension.ts as part of
// the Task 1.11 residual sweep (2026-08-31).
//
// shouldSkipRepoFile keeps its exact top-level name: scripts/smoke_test.cjs
// binds it directly off the bundle's __test export.

import * as fs from 'fs';
import * as path from 'path';
import { findAvailableCommand } from './toolExecution';

export function quoteCmdArg(value: string): string {
    return `"${value.replace(/"/g, '\\"')}"`;
}

export function quotePowerShellSingle(value: string): string {
    return `'${value.replace(/'/g, "''")}'`;
}

export function getDefaultRepoBuildCommand(rootPath: string): string {
    const buildScript = path.join(rootPath, 'build-codeql.ps1');
    if (fs.existsSync(buildScript)) {
        return `powershell -ExecutionPolicy Bypass -File ${quoteCmdArg(buildScript)}`;
    }

    const cmakeLists = path.join(rootPath, 'CMakeLists.txt');
    const cmake = findAvailableCommand(['cmake']);
    if (fs.existsSync(cmakeLists) && cmake) {
        const buildDir = path.join(rootPath, '.vulsdetector-build');
        return `${quoteCmdArg(cmake)} -S ${quoteCmdArg(rootPath)} -B ${quoteCmdArg(buildDir)} && ${quoteCmdArg(cmake)} --build ${quoteCmdArg(buildDir)} --config Debug`;
    }

    const makeCommand = findAvailableCommand(['make', 'mingw32-make']);
    if (makeCommand && (fs.existsSync(path.join(rootPath, 'Makefile')) || fs.existsSync(path.join(rootPath, 'makefile')))) {
        return quoteCmdArg(makeCommand);
    }

    return '';
}

export function getCompilableCppSources(sourceFiles: string[]): string[] {
    return sourceFiles.filter(file => ['.c', '.cc', '.cpp', '.cxx'].includes(path.extname(file).toLowerCase()));
}

export function getHeaderSources(sourceFiles: string[]): string[] {
    return sourceFiles.filter(file => ['.h', '.hh', '.hpp', '.hxx'].includes(path.extname(file).toLowerCase()));
}

export function createHeaderOnlyCodeQLStubs(buildDir: string, sourceFiles: string[]): string[] {
    return getHeaderSources(sourceFiles).map((headerPath, index) => {
        const includePath = headerPath.replace(/\\/g, '/').replace(/"/g, '\\"');
        const stubPath = path.join(buildDir, `codeql-header-${index}.cpp`);
        fs.writeFileSync(stubPath, `#include "${includePath}"\nint vulsdetector_header_stub_${index}() { return 0; }\n`, 'utf8');
        return stubPath;
    });
}

export function isSupportedSourceFile(filePath: string): boolean {
    return ['.c', '.cc', '.cpp', '.cxx', '.h', '.hh', '.hpp', '.hxx'].includes(path.extname(filePath).toLowerCase());
}

export function shouldSkipRepoFile(filePath: string): boolean {
    const normalized = filePath.replace(/\\/g, '/').toLowerCase();
    const knownDirectory = [
        '/.git/',
        '/node_modules/',
        '/dist/',
        '/out/',
        '/build/',
        '/cmake-build',
        '/.vscode/',
        '/.vulsdetector-',
        '/test/',
        '/tests/',
        '/docs/',
        '/examples/',
        '/contrib/',
        '/vendor/',
        '/third_party/',
        '/external/'
    ].some(part => normalized.includes(part));
    if (knownDirectory) { return true; }
    return normalized.split('/').slice(0, -1).some(part =>
        /^(?:test|tests|demo|example|examples|sample|samples)(?:[-_].*)?$/.test(part)
    );
}

export function isRepoTestOrDemoFile(filePath: string): boolean {
    const basename = path.basename(filePath).toLowerCase();
    return /(?:^|[-_.])(test|tests|demo|example|sample)(?:[-_.]|$)/.test(basename)
        || basename.endsWith('test.cpp')
        || basename.endsWith('tests.cpp');
}
