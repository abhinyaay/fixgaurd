/**
 * End-to-end: real Python layer, real files, no external linters required.
 */
import * as fs from 'fs';
import * as path from 'path';
import { runScan } from '../src/core/scanner';
import { ExecutionMode } from '../src/cli/modes';
import { getPythonBridge } from '../src/bridge/bridge';
import { rollback } from '../src/snapshots/rollback';
import { loadRun } from '../src/core/run-store';
import { cleanup, tempProject } from './helpers';

jest.setTimeout(120000);

const APP = [
    "var express = require('express')",
    'const app = express()',
    "const api_key = 'abcdefghijklmnopqrstuvwxyz123456'",
    "app.get('/u', (req, res) => {",
    "  const q = 'SELECT * FROM users WHERE id = ' + req.query['id']",
    '  res.send(q)',
    '})',
    ''
].join('\n');

const PY = 'import os\n\n\ndef f(x):\n    if x == None:\n        return 1\n    return 2\n';

let stdoutSpy: jest.SpyInstance;
beforeEach(() => {
    stdoutSpy = jest.spyOn(process.stdout, 'write').mockImplementation(() => true);
});
afterEach(() => stdoutSpy.mockRestore());

describe('python bridge', () => {
    it('passes paths with quotes and backslashes safely', async () => {
        const dir = tempProject({ "it's \"odd\" \\ dir/a.py": 'x = 1\n' });
        try {
            const target = path.join(dir, "it's \"odd\" \\ dir");
            const result = await getPythonBridge().analyze({ file: target, language: 'python', analyzerType: 'secrets' });
            expect(result.success).toBe(true);
            expect(result.data).toEqual([]);
        } finally {
            cleanup(dir);
        }
    });

    it('refuses modules outside the allow-list', async () => {
        const result = await getPythonBridge().call('os', 'system', { command: 'echo hi' });
        expect(result.success).toBe(false);
        expect(result.error).toMatch(/Not allowed/);
    });
});

describe('scan', () => {
    it('observe mode reports each issue once and changes nothing', async () => {
        const dir = tempProject({ 'app.js': APP, 'util.py': PY, 'package.json': '{"name":"x","dependencies":{"express":"4"}}' });
        try {
            const result = await runScan(dir, ExecutionMode.OBSERVE, { quiet: true });
            const rules = result.findings.map(f => `${path.basename(f.file || '')}:${f.line}:${f.rule}`);
            expect(rules).toEqual(expect.arrayContaining([
                'app.js:3:secret-detection', 'app.js:5:sql-injection', 'app.js:1:no-var', 'util.py:5:E711'
            ]));
            expect(new Set(rules).size).toBe(rules.length);
            expect(result.exitCode).toBe(0);
            expect(fs.readFileSync(path.join(dir, 'app.js'), 'utf-8')).toBe(APP);

            const saved = loadRun(dir);
            expect(saved?.runId).toBe(result.runId);
            expect(saved?.findings.every(f => !path.isAbsolute(f.file || ''))).toBe(true);
        } finally {
            cleanup(dir);
        }
    });

    it('ci mode fails on critical findings and honours --fail-on none', async () => {
        const dir = tempProject({ 'app.js': APP });
        try {
            expect((await runScan(dir, ExecutionMode.CI, { quiet: true })).exitCode).toBe(1);
            expect((await runScan(dir, ExecutionMode.CI, { quiet: true, failOn: 'none' })).exitCode).toBe(0);
        } finally {
            cleanup(dir);
        }
    });

    it('respects config ignores and inline suppressions', async () => {
        const dir = tempProject({
            'app.js': "const api_key = 'abcdefghijklmnopqrstuvwxyz123456' // fixguard-ignore\n",
            'gen/b.js': "const token = 'abcdefghijklmnopqrstuvwxyz123456'\n",
            '.fixguardrc.json': JSON.stringify({ ignore: ['gen/**'] })
        });
        try {
            const result = await runScan(dir, ExecutionMode.CI, { quiet: true });
            expect(result.findings).toHaveLength(0);
            expect(result.exitCode).toBe(0);
        } finally {
            cleanup(dir);
        }
    });

    it('safe-fix applies low-risk fixes, verifies, and can be rolled back', async () => {
        const dir = tempProject({ 'util.py': PY });
        try {
            const result = await runScan(dir, ExecutionMode.SAFE_FIX, { quiet: true });
            // E711 plus the unused `import os` (F401)
            expect(result.patchesApplied.map(p => p.rule).sort()).toEqual(['E711', 'F401']);
            expect(result.rolledBack).toBe(false);
            const fixed = fs.readFileSync(path.join(dir, 'util.py'), 'utf-8');
            expect(fixed).toContain('if x is None:');
            expect(fixed).not.toContain('import os');

            const undo = await rollback(result.runId, { path: dir });
            expect(undo.success).toBe(true);
            expect(fs.readFileSync(path.join(dir, 'util.py'), 'utf-8')).toBe(PY);
        } finally {
            cleanup(dir);
        }
    });

    it('applies several fixes in one file without corrupting it (bottom-up)', async () => {
        const src = 'def f(a, b):\n    if a == None:\n        pass\n    if b == None:\n        pass\n    return a != None\n';
        const dir = tempProject({ 'm.py': src });
        try {
            const result = await runScan(dir, ExecutionMode.SAFE_FIX, { quiet: true });
            expect(result.patchesApplied).toHaveLength(3);
            expect(fs.readFileSync(path.join(dir, 'm.py'), 'utf-8')).toBe(
                'def f(a, b):\n    if a is None:\n        pass\n    if b is None:\n        pass\n    return a is not None\n'
            );
        } finally {
            cleanup(dir);
        }
    });

    it('guided-refactor proposes without changing files when not interactive', async () => {
        const dir = tempProject({ 'app.js': "var a = 1\nif (a == 2) { a = 3 }\n" });
        try {
            const result = await runScan(dir, ExecutionMode.GUIDED_REFACTOR, { quiet: true });
            expect(result.patchesProposed.length).toBeGreaterThanOrEqual(2);
            expect(result.patchesApplied).toHaveLength(0);
            expect(fs.readFileSync(path.join(dir, 'app.js'), 'utf-8')).toBe("var a = 1\nif (a == 2) { a = 3 }\n");
        } finally {
            cleanup(dir);
        }
    });
});
