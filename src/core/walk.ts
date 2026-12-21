/**
 * Dependency-free file finder used for environment detection and heal.
 * Supports `**`, `*`, `?` and `{a,b}` patterns, relative to `cwd`.
 * Like glob, a pattern without "/" only matches at the top level.
 */

import * as fs from 'fs';
import * as path from 'path';
import { globToRegExp } from '../config/config';

export const SKIP_DIRS = new Set([
    'node_modules', '.git', 'dist', 'build', '.fixguard', 'coverage', '.venv', 'venv',
    '__pycache__', 'target', 'vendor', '.next', '.nuxt', '.tox', '.mypy_cache', '.pytest_cache'
]);

export interface FindOptions {
    cwd: string;
    maxDepth?: number;
    /** Extra directory names to skip */
    skipDirs?: string[];
    /** Stop after this many matches */
    limit?: number;
    absolute?: boolean;
}

/** Expand `{a,b}` groups into separate patterns. */
export function expandBraces(pattern: string): string[] {
    const match = pattern.match(/\{([^{}]*)\}/);
    if (!match || match.index === undefined) return [pattern];
    const before = pattern.slice(0, match.index);
    const after = pattern.slice(match.index + match[0].length);
    return match[1].split(',').flatMap(option => expandBraces(before + option + after));
}

export function findFiles(pattern: string, options: FindOptions): string[] {
    const regexes = expandBraces(pattern).map(globToRegExp);
    const skip = new Set([...SKIP_DIRS, ...(options.skipDirs || [])]);
    const maxDepth = options.maxDepth ?? 8;
    const limit = options.limit ?? Infinity;
    const results: string[] = [];

    const visit = (dir: string, depth: number) => {
        if (results.length >= limit || depth > maxDepth) return;
        let entries: fs.Dirent[];
        try {
            entries = fs.readdirSync(dir, { withFileTypes: true });
        } catch {
            return;
        }
        for (const entry of entries) {
            if (results.length >= limit) return;
            const full = path.join(dir, entry.name);
            const relative = path.relative(options.cwd, full).split(path.sep).join('/');
            if (entry.isDirectory()) {
                if (skip.has(entry.name)) continue;
                if (regexes.some(re => re.test(relative))) results.push(options.absolute ? full : relative);
                visit(full, depth + 1);
            } else if (regexes.some(re => re.test(relative))) {
                results.push(options.absolute ? full : relative);
            }
        }
    };

    visit(options.cwd, 1);
    return results;
}
