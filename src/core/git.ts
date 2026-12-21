/**
 * Git helpers for `scan --changed` and the pre-commit hook.
 */

import { execFileSync } from 'child_process';
import * as path from 'path';

function git(cwd: string, args: string[]): string | null {
    try {
        return execFileSync('git', args, { cwd, encoding: 'utf-8', stdio: ['ignore', 'pipe', 'ignore'], timeout: 30000 });
    } catch {
        return null;
    }
}

export function gitRoot(dir: string): string | null {
    const out = git(dir, ['rev-parse', '--show-toplevel']);
    return out ? path.resolve(out.trim()) : null;
}

function lines(out: string | null): string[] {
    return (out || '').split('\n').map(l => l.trim()).filter(Boolean);
}

export interface ChangedFilesOptions {
    /** Compare against this ref (default HEAD). Branch names use their merge-base with HEAD. */
    ref?: string;
    /** Only files staged for commit (pre-commit hook) */
    staged?: boolean;
}

/**
 * Absolute paths of files that were added, copied, modified or renamed,
 * plus untracked files (unless `staged`). Deleted files are left out.
 */
export function changedFiles(dir: string, options: ChangedFilesOptions = {}): string[] {
    const root = gitRoot(dir);
    if (!root) throw new Error('--changed needs a git repository');

    const files = new Set<string>();
    // FixGuard's own runtime files are never part of the change
    const add = (list: string[]) => list
        .filter(f => !f.split('/').includes('.fixguard'))
        .forEach(f => files.add(path.resolve(root, f)));
    const hasHead = git(root, ['rev-parse', '--verify', '--quiet', 'HEAD']) !== null;

    if (options.staged) {
        add(lines(git(root, ['diff', '--cached', '--name-only', '--diff-filter=ACMR'])));
        return Array.from(files).sort();
    }

    let base = options.ref || 'HEAD';
    if (base !== 'HEAD') {
        if (git(root, ['rev-parse', '--verify', '--quiet', `${base}^{commit}`]) === null) {
            throw new Error(`Unknown git ref: ${base}`);
        }
        // Only what this branch changed, not what landed on the base since
        const mergeBase = git(root, ['merge-base', base, 'HEAD']);
        if (mergeBase) base = mergeBase.trim();
    }

    if (hasHead) {
        add(lines(git(root, ['diff', '--name-only', '--diff-filter=ACMR', base])));
    } else {
        add(lines(git(root, ['ls-files'])));  // first commit: everything is new
    }
    add(lines(git(root, ['ls-files', '--others', '--exclude-standard'])));
    return Array.from(files).sort();
}
