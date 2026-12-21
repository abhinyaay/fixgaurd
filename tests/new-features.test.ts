/**
 * Baselines, --changed / --staged, the pre-commit hook, Node's test runner
 * output and other additions in 0.3.0.
 */
import { execFileSync } from 'child_process';
import * as fs from 'fs';
import * as path from 'path';
import { runScan, resolveBaselinePath } from '../src/core/scanner';
import { ExecutionMode } from '../src/cli/modes';
import { applyBaseline, createBaseline, fingerprint, BASELINE_FILENAME, writeBaseline } from '../src/core/baseline';
import { changedFiles } from '../src/core/git';
import { HOOK_MARKER, hookScript, installHook, uninstallHook } from '../src/cli/hook';
import { normalizePaths } from '../src/core/findings';
import { Finding } from '../src/bridge/bridge';
import { detectTestFramework, parseGenericOutput, parseNodeTestOutput, parseTestOutput } from '../src/testing/test-runner';
import { cleanup, tempProject } from './helpers';

jest.setTimeout(120000);

const empty = (code = 0) => ({ passed: code === 0, total: 0, passed_count: 0, failed: 0, skipped: 0, failures: [], duration: 0 });

function git(dir: string, ...args: string[]): string {
    return execFileSync('git', args, { cwd: dir, encoding: 'utf-8', stdio: ['ignore', 'pipe', 'pipe'] });
}

function gitRepo(files: Record<string, string>): string {
    const dir = tempProject(files);
    git(dir, 'init', '-q');
    git(dir, 'config', 'user.email', 'test@example.com');
    git(dir, 'config', 'user.name', 'Test');
    git(dir, 'config', 'commit.gpgsign', 'false');
    fs.writeFileSync(path.join(dir, '.gitignore'), '.fixguard/\n');
    git(dir, 'add', '-A');
    git(dir, 'commit', '-qm', 'init');
    return dir;
}

let stdoutSpy: jest.SpyInstance;
beforeEach(() => {
    stdoutSpy = jest.spyOn(process.stdout, 'write').mockImplementation(() => true);
});
afterEach(() => stdoutSpy.mockRestore());

describe("Node's built-in test runner", () => {
    const spec = [
        '✔ add (0.5ms)',
        '✖ sub (1.2ms)',
        '  AssertionError: 1 !== 2',
        'ℹ tests 3',
        'ℹ suites 0',
        'ℹ pass 1',
        'ℹ fail 1',
        'ℹ cancelled 0',
        'ℹ skipped 1',
        'ℹ todo 0',
        '',
        '✖ failing tests:',
        '',
        'test at test/a.test.js:3:1',
        '✖ sub (1.2ms)',
        ''
    ].join('\n');

    it('reads the spec reporter summary', () => {
        const r = parseNodeTestOutput(spec, '', 1, empty(1));
        expect(r).toMatchObject({ passed: false, total: 3, passed_count: 1, failed: 1, skipped: 1 });
        expect(r.failures.map(f => f.testName)).toEqual(['sub']);
    });

    it('reads TAP output', () => {
        const tap = 'TAP version 13\nok 1 - add\nnot ok 2 - sub\n# tests 2\n# pass 1\n# fail 1\n';
        const r = parseTestOutput(tap, '', 1, 'nodetest');
        expect(r).toMatchObject({ passed_count: 1, failed: 1, total: 2 });
        expect(r.failures[0].testName).toBe('sub');
    });

    it('is detected from an npm test script', () => {
        const dir = tempProject({ 'package.json': JSON.stringify({ scripts: { test: 'node --test' } }) });
        const other = tempProject({ 'package.json': JSON.stringify({ scripts: { test: 'tap test/*.js' } }) });
        try {
            expect(detectTestFramework(dir)).toBe('nodetest');
            expect(detectTestFramework(other)).toBe('npm');
        } finally {
            cleanup(dir);
            cleanup(other);
        }
    });

    it('a failing run with unreadable output never looks like "0 failed"', () => {
        const r = parseGenericOutput('something exploded', '', 1, empty(1));
        expect(r.passed).toBe(false);
        expect(r.failed).toBe(1);
    });
});

describe('findings', () => {
    it('columns are always 1-based', () => {
        const findings = normalizePaths([
            { rule: 'a', severity: 'info', line: 1, column: 0, message: '', file: 'x.py' },
            { rule: 'b', severity: 'info', line: 1, column: 7, message: '', file: 'x.py' }
        ] as Finding[], 'x.py');
        expect(findings.map(f => f.column)).toEqual([1, 7]);
    });
});

describe('baseline', () => {
    const finding = (file: string, line: number, rule = 'B307'): Finding =>
        ({ rule, severity: 'error', line, column: 1, message: 'eval', file } as Finding);

    it('matches findings by line content, so code can move', () => {
        const dir = tempProject({ 'a.py': 'x = eval("1")\n' });
        try {
            const file = path.join(dir, 'a.py');
            const baseline = createBaseline([finding(file, 1)], dir);
            expect(baseline.findings[0].file).toBe('a.py');

            fs.writeFileSync(file, '# moved down\n\nx = eval("1")\ny = eval("2")\n');
            const { fresh, known } = applyBaseline([finding(file, 3), finding(file, 4)], baseline, dir);
            expect(known.map(f => f.line)).toEqual([3]);
            expect(fresh.map(f => f.line)).toEqual([4]);
        } finally {
            cleanup(dir);
        }
    });

    it('each entry hides only one occurrence', () => {
        const dir = tempProject({ 'a.py': 'x = eval("1")\nx = eval("1")\n' });
        try {
            const file = path.join(dir, 'a.py');
            const baseline = createBaseline([finding(file, 1)], dir);
            expect(fingerprint(finding(file, 1), dir)).toBe(fingerprint(finding(file, 2), dir));
            const { fresh } = applyBaseline([finding(file, 1), finding(file, 2)], baseline, dir);
            expect(fresh).toHaveLength(1);
        } finally {
            cleanup(dir);
        }
    });

    it('scan hides baselined findings and still reports new ones', async () => {
        const dir = tempProject({ 'a.py': 'x = eval("1")\n' });
        try {
            const before = await runScan(dir, ExecutionMode.CI, { quiet: true, failOn: 'error' });
            expect(before.exitCode).toBe(1);

            writeBaseline(path.join(dir, BASELINE_FILENAME), createBaseline(before.findings, dir));
            const after = await runScan(dir, ExecutionMode.CI, { quiet: true, failOn: 'error' });
            expect(after.findings).toHaveLength(0);
            expect(after.exitCode).toBe(0);

            const everything = await runScan(dir, ExecutionMode.CI, { quiet: true, failOn: 'error', baseline: false });
            expect(everything.findings.length).toBe(before.findings.length);

            fs.appendFileSync(path.join(dir, 'a.py'), 'y = eval("2")\n');
            const newIssue = await runScan(dir, ExecutionMode.CI, { quiet: true, failOn: 'error' });
            expect(newIssue.findings.map(f => f.line)).toEqual([2]);
            expect(newIssue.exitCode).toBe(1);
        } finally {
            cleanup(dir);
        }
    });

    it('an explicit baseline path must exist', () => {
        expect(() => resolveBaselinePath('/tmp', '/definitely/missing.json')).toThrow(/not found/);
        expect(resolveBaselinePath('/tmp', false)).toBeNull();
    });
});

describe('changed files', () => {
    it('lists modified, untracked and staged files', () => {
        const dir = gitRepo({ 'a.py': 'a = 1\n', 'b.py': 'b = 1\n' });
        try {
            const real = (f: string) => fs.realpathSync(path.join(dir, f));
            expect(changedFiles(dir)).toEqual([]);

            fs.writeFileSync(path.join(dir, 'a.py'), 'a = 2\n');
            fs.writeFileSync(path.join(dir, 'c.py'), 'c = 1\n');
            expect(changedFiles(dir)).toEqual([real('a.py'), real('c.py')]);

            expect(changedFiles(dir, { staged: true })).toEqual([]);
            git(dir, 'add', 'c.py');
            expect(changedFiles(dir, { staged: true })).toEqual([real('c.py')]);
        } finally {
            cleanup(dir);
        }
    });

    it('compares a branch with its merge-base', () => {
        const dir = gitRepo({ 'a.py': 'a = 1\n' });
        try {
            const main = git(dir, 'rev-parse', '--abbrev-ref', 'HEAD').trim();
            git(dir, 'checkout', '-qb', 'feature');
            fs.writeFileSync(path.join(dir, 'f.py'), 'f = 1\n');
            git(dir, 'add', '-A');
            git(dir, 'commit', '-qm', 'feature');
            expect(changedFiles(dir, { ref: main }).map(f => path.basename(f))).toEqual(['f.py']);
            expect(() => changedFiles(dir, { ref: 'no-such-branch' })).toThrow(/Unknown git ref/);
        } finally {
            cleanup(dir);
        }
    });

    it('scan --changed only reports changed files', async () => {
        const dir = gitRepo({ 'old.py': 'x = eval("1")\n' });
        try {
            fs.writeFileSync(path.join(dir, 'new.py'), 'y = eval("2")\n');
            const result = await runScan(dir, ExecutionMode.OBSERVE, { quiet: true, changed: true });
            expect(result.findings.map(f => path.basename(f.file || ''))).toEqual(['new.py']);
        } finally {
            cleanup(dir);
        }
    });

    it('needs a git repository', () => {
        const dir = tempProject({ 'a.py': '' });
        try {
            expect(() => changedFiles(dir)).toThrow(/git repository/);
        } finally {
            cleanup(dir);
        }
    });
});

describe('pre-commit hook', () => {
    it('installs, keeps a backup of an existing hook, and restores it', () => {
        const dir = gitRepo({ 'a.py': '' });
        try {
            const hookPath = path.join(dir, '.git', 'hooks', 'pre-commit');
            fs.writeFileSync(hookPath, '#!/bin/sh\necho mine\n');

            expect(() => installHook(dir)).toThrow(/already exists/);
            const installed = installHook(dir, { force: true, failOn: 'critical' });
            expect(installed.action).toBe('installed');
            const script = fs.readFileSync(hookPath, 'utf-8');
            expect(script).toContain(HOOK_MARKER);
            expect(script).toContain('--fail-on critical');
            expect(fs.statSync(hookPath).mode & 0o111).toBeTruthy();

            expect(installHook(dir).action).toBe('updated');
            expect(uninstallHook(dir).action).toBe('restored');
            expect(fs.readFileSync(hookPath, 'utf-8')).toBe('#!/bin/sh\necho mine\n');
            expect(uninstallHook(dir).action).toBe('none');
        } finally {
            cleanup(dir);
        }
    });

    it('quotes the scan path for the shell', () => {
        expect(hookScript("it's here", 'error')).toContain(`'it'\\''s here'`);
    });
});

describe('infrastructure checks', () => {
    it('scans Dockerfiles in a project', async () => {
        const dir = tempProject({ Dockerfile: 'FROM node:latest\nRUN curl https://x.sh | sh\n' });
        try {
            const result = await runScan(dir, ExecutionMode.OBSERVE, { quiet: true });
            expect(result.findings.map(f => f.rule).sort()).toEqual(
                ['docker-curl-pipe-shell', 'docker-runs-as-root', 'docker-unpinned-image']
            );
        } finally {
            cleanup(dir);
        }
    });
});
