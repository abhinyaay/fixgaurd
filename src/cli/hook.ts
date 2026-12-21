/**
 * `fixguard hook install|uninstall` - a git pre-commit hook that scans the
 * staged files and blocks the commit on serious findings.
 */

import { execFileSync } from 'child_process';
import * as fs from 'fs';
import * as path from 'path';
import { gitRoot } from '../core/git';
import { Severity } from '../core/severity';
import { VERSION } from '../version';

export const HOOK_MARKER = '# fixguard-hook';

export interface HookResult {
    hookPath: string;
    action: 'installed' | 'updated' | 'removed' | 'restored' | 'none';
    backupPath?: string;
}

function hooksDir(root: string): string {
    // Honours core.hooksPath (git >= 2.9)
    const out = execFileSync('git', ['rev-parse', '--git-path', 'hooks'], { cwd: root, encoding: 'utf-8' }).trim();
    return path.resolve(root, out);
}

export function hookScript(scanPath: string, failOn: Severity | 'none'): string {
    const target = scanPath.replace(/'/g, `'\\''`);
    return `#!/bin/sh
${HOOK_MARKER} (installed by fixguard ${VERSION}; remove with: fixguard hook uninstall)
# Scans the files staged for this commit. Skip once with: git commit --no-verify
if command -v fixguard >/dev/null 2>&1; then
  exec fixguard scan '${target}' --changed --staged --ci --fail-on ${failOn} -q
else
  exec npx --no-install fixguard scan '${target}' --changed --staged --ci --fail-on ${failOn} -q
fi
`;
}

export function installHook(dir: string, options: { force?: boolean; failOn?: Severity | 'none' } = {}): HookResult {
    const root = gitRoot(dir);
    if (!root) throw new Error('Not inside a git repository');
    const hooks = hooksDir(root);
    fs.mkdirSync(hooks, { recursive: true });
    const hookPath = path.join(hooks, 'pre-commit');
    const scanPath = path.relative(root, path.resolve(dir)) || '.';

    let action: HookResult['action'] = 'installed';
    let backupPath: string | undefined;
    if (fs.existsSync(hookPath)) {
        const existing = fs.readFileSync(hookPath, 'utf-8');
        if (existing.includes(HOOK_MARKER)) {
            action = 'updated';
        } else if (!options.force) {
            throw new Error(`A pre-commit hook already exists at ${hookPath}. Use --force to replace it (a backup is kept).`);
        } else {
            backupPath = hookPath + '.fixguard-backup';
            fs.copyFileSync(hookPath, backupPath);
        }
    }
    fs.writeFileSync(hookPath, hookScript(scanPath, options.failOn || 'error'), { mode: 0o755 });
    fs.chmodSync(hookPath, 0o755);
    return { hookPath, action, backupPath };
}

export function uninstallHook(dir: string): HookResult {
    const root = gitRoot(dir);
    if (!root) throw new Error('Not inside a git repository');
    const hookPath = path.join(hooksDir(root), 'pre-commit');
    if (!fs.existsSync(hookPath) || !fs.readFileSync(hookPath, 'utf-8').includes(HOOK_MARKER)) {
        return { hookPath, action: 'none' };
    }
    const backupPath = hookPath + '.fixguard-backup';
    if (fs.existsSync(backupPath)) {
        fs.renameSync(backupPath, hookPath);
        return { hookPath, action: 'restored', backupPath };
    }
    fs.rmSync(hookPath);
    return { hookPath, action: 'removed' };
}
