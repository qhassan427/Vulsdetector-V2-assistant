export type VerificationState = 'not-run' | 'running' | 'passed' | 'failed' | 'blocked' | 'stale';

export type VerificationCheck =
    | 'syntax'
    | 'originating scanner'
    | 'new findings'
    | 'property'
    | 'configured test'
    | 'inputs';

export interface VerificationDiagnostic {
    state: VerificationState;
    check?: VerificationCheck;
    reason?: string;
    message: string;
}

export function getScannerName(engine: string): string {
    const norm = (engine || '').toLowerCase();
    if (norm === 'codeql') { return 'CodeQL'; }
    if (norm === 'semgrep') { return 'Semgrep'; }
    if (norm === 'cppcheck') { return 'Cppcheck'; }
    return engine || 'Scanner';
}

export function formatVerificationDiagnostic(
    state: VerificationState,
    check?: VerificationCheck,
    reason?: string,
    engine = 'codeql'
): VerificationDiagnostic {
    const scanner = getScannerName(engine);
    let message = '';
    switch (state) {
        case 'passed':
            message = 'Fix verification passed. The certified patch is ready to apply.';
            break;
        case 'running':
            message = `Verifying suggested fix with ${scanner}...`;
            break;
        case 'stale':
            message = reason
                ? `Verification is stale: ${reason}`
                : 'Source or configuration changed after verification; fresh verification required.';
            break;
        case 'blocked':
            message = reason
                ? `Verification blocked: ${reason}`
                : 'Verification blocked: prerequisites not met.';
            break;
        case 'failed':
            if (check === 'syntax') {
                message = `Fix verification failed on syntax check: ${reason || 'the patched source did not pass syntax checks.'}`;
            } else if (check === 'originating scanner') {
                message = `${scanner} verification failed: ${reason || 'the originating alert remains.'}`;
            } else if (check === 'new findings') {
                message = `${scanner} verification failed on new findings: ${reason || 'new alerts were introduced by the patch.'}`;
            } else if (check === 'property') {
                message = `Fix verification failed on property check: ${reason || 'vulnerability property check failed.'}`;
            } else if (check === 'configured test') {
                message = `Fix verification failed on configured test: ${reason || 'configured project test failed.'}`;
            } else if (check === 'inputs') {
                message = `Fix verification failed on verification inputs: ${reason || 'inputs could not be verified.'}`;
            } else {
                message = `${scanner} verification failed: ${reason || 'verification did not pass.'}`;
            }
            break;
        case 'not-run':
        default:
            message = reason ? `Fix verification: ${reason}` : 'Verification has not run. Suggested fix requires verification before applying.';
            break;
    }
    return { state, check, reason, message };
}

export function getScannerVerifyLabel(engine: string, supported = true): string {
    const scanner = getScannerName(engine);
    if (!supported) {
        return `Verification unavailable for ${scanner}`;
    }
    return `Verify fix with ${scanner}`;
}
