import { ExplainerOutput } from './findingTypes';

/** Automatic explanations must not launch a full CodeQL repair analysis. */
export function deferAutomaticCodeQLVerification(candidate: ExplainerOutput): ExplainerOutput {
    return {
        ...candidate,
        fix_verification: {
            status: 'warning',
            warnings: ['Verification has not run. Select Verify fix with CodeQL before applying.']
        }
    };
}

/** A failed CodeQL attempt is expensive; leave its explanation for an explicit retry. */
export function shouldRetryFixVerification(engine: string, attemptsLeft: number): boolean {
    return engine !== 'codeql' && attemptsLeft > 0;
}
