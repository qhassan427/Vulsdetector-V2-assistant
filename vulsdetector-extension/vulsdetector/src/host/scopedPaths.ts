import { realpathSync, statSync } from 'node:fs';
import { isAbsolute, relative, resolve, sep } from 'node:path';

export function isInsideRoot(root: string, candidate: string): boolean {
    const rel = relative(root, candidate);
    return rel !== '..' && !rel.startsWith(`..${sep}`) && !isAbsolute(rel);
}

export function workspaceRoot(input: string): string {
    const root = realpathSync.native(resolve(input));
    if (!statSync(root).isDirectory()) { throw new Error('Workspace root must be a directory.'); }
    return root;
}

export function workspaceFile(root: string, input: string): string {
    const candidate = resolve(root, input);
    if (!isInsideRoot(root, candidate)) { throw new Error('Path must be inside the workspace root.'); }
    const canonical = realpathSync.native(candidate);
    if (!isInsideRoot(root, canonical)) { throw new Error('Path resolves outside the workspace root.'); }
    if (!statSync(canonical).isFile()) { throw new Error('Expected a workspace file.'); }
    return canonical;
}
