import { applyCoverageState, handleCoverageInteraction } from '../coverageInteraction';
import '../coverage.css';

// The legacy host acquires the API once, before loading this bundle.
declare const vscode: { getState?(): unknown; setState?(state: unknown): void };
const saved = vscode.getState?.();
const previous = saved && typeof saved === 'object' ? saved as Record<string, unknown> : {};
const state = { open: previous.coverageOpen === true, visibleIssueCount: typeof previous.coverageVisibleCount === 'number' && Number.isFinite(previous.coverageVisibleCount) ? Math.max(50, Math.floor(previous.coverageVisibleCount)) : 50 };
document.addEventListener('click', event => {
    if (handleCoverageInteraction(event, state)) {
        vscode.setState?.({ ...previous, coverageOpen: state.open, coverageVisibleCount: state.visibleIssueCount });
    }
});
document.querySelectorAll<HTMLElement>('.coverage-presentation').forEach(section => applyCoverageState(section, state));
document.addEventListener('vulsdetector:coverage-refresh', () => {
    document.querySelectorAll<HTMLElement>('.coverage-presentation').forEach(section => applyCoverageState(section, state));
});
