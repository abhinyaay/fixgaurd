/**
 * 0.4.0: custom rules, several test suites per project, summary reports,
 * Go / shell / infrastructure languages in scans.
 */
import { execFileSync } from 'child_process';
import * as fs from 'fs';
import * as path from 'path';
import { runScan } from '../src/core/scanner';
import { ExecutionMode } from '../src/cli/modes';
import { mergeConfig, parseCustomRules } from '../src/config/config';
import { runCustomRules } from '../src/core/custom-rules';
import { changedFiles } from '../src/core/git';
import { detectTestFrameworks, runTestSuites } from '../src/testing/test-runner';
import { generateSummaryReport, SUMMARY_MARKER } from '../src/reporting/reporter';
import { RunRecord } from '../src/core/run-store';
import { cleanup, tempProject } from './helpers';

jest.setTimeout(120000);

let stdoutSpy: jest.SpyInstance;
beforeEach(() => {
    stdoutSpy = jest.spyOn(process.stdout, 'write').mockImplementation(() => true);
});
afterEach(() => stdoutSpy.mockRestore());

describe('custom rules', () => {
    const rule = { id: 'no-prod-url', pattern: 'api\\.example\\.com', message: 'Use API_URL', severity: 'error' };

    it('validates the configuration', () => {
        expect(parseCustomRules([rule])[0]).toMatchObject({ id: 'no-prod-url', severity: 'error', category: 'custom', flags: '' });
        expect(parseCustomRules([{ ...rule, severity: undefined }])[0].severity).toBe('warning');
        expect(() => parseCustomRules([{ ...rule, pattern: '(' }])).toThrow(/not a valid regular expression/);
        expect(() => parseCustomRules([{ ...rule, id: 'has space' }])).toThrow(/id must be/);
        expect(() => parseCustomRules([rule, rule])).toThrow(/used twice/);
        expect(() => parseCustomRules([{ ...rule, flags: 'g' }])).toThrow(/flags/);
        expect(() => parseCustomRules([{ ...rule, severity: 'none' }])).toThrow(/severity/);
        expect(() => parseCustomRules([{ ...rule, message: '' }])).toThrow(/message/);
        expect(() => mergeConfig({ customRules: {} })).toThrow(/must be an array/);
    });

    it('matches lines in the files it applies to, skipping binaries', () => {
        const dir = tempProject({
            'src/a.ts': "const u = 'https://api.example.com';\nconst v = 'https://API.example.com';\n",
            'docs/readme.md': 'see api.example.com\n',
            'src/img.bin': ''
        });
        try {
            fs.writeFileSync(path.join(dir, 'src/img.bin'), Buffer.from([0x61, 0x70, 0x69, 0x00, 0x2e]));
            const rules = parseCustomRules([{ ...rule, files: ['src/**'] }]);
            const findings = runCustomRules(dir, dir, rules);
            expect(findings.map(f => [path.relative(dir, f.file!), f.line, f.column])).toEqual([['src/a.ts', 1, 20]]);

            const ci = parseCustomRules([{ ...rule, flags: 'i' }]);
            expect(runCustomRules(dir, dir, ci)).toHaveLength(3);
            expect(runCustomRules(dir, dir, ci, ['docs/**'])).toHaveLength(2);
        } finally {
            cleanup(dir);
        }
    });

    it('take part in scans, suppression comments and --fail-on', async () => {
        const dir = tempProject({
            '.fixguardrc.json': JSON.stringify({ customRules: [{ ...rule, files: ['**/*.js'] }] }),
            'a.js': "fetch('https://api.example.com/x');\nfetch('https://api.example.com/y'); // fixguard-ignore: no-prod-url\n"
        });
        try {
            const result = await runScan(dir, ExecutionMode.CI, { quiet: true, failOn: 'error' });
            const custom = result.findings.filter(f => f.rule === 'no-prod-url');
            expect(custom.map(f => f.line)).toEqual([1]);
            expect(custom[0].tool).toBe('fixguard-custom');
            expect(result.exitCode).toBe(1);
        } finally {
            cleanup(dir);
        }
    });
});

describe('several test suites', () => {
    const mixed = {
        'package.json': JSON.stringify({ name: 'mx', scripts: { test: 'node --test' } }),
        'test/a.test.js': "const test = require('node:test');\ntest('js', () => {});\n",
        'lib.py': 'def is_true(x):\n    return x == True\n',
        'tests/test_lib.py': 'import os, sys\nsys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))\n' +
            'from lib import is_true\n\n\ndef test_truthy():\n    assert is_true(1)\n'
    };

    it('detects every suite in a mixed project', () => {
        const dir = tempProject(mixed);
        const scripted = tempProject({ 'package.json': JSON.stringify({ scripts: { test: 'pytest -q' } }), 'tests/test_x.py': '' });
        try {
            expect(detectTestFrameworks(dir)).toEqual(['nodetest', 'pytest']);
            // An npm script that already runs pytest is not run twice
            expect(detectTestFrameworks(scripted)).toEqual(['npm']);
        } finally {
            cleanup(dir);
            cleanup(scripted);
        }
    });

    it('runs them all and keeps per-suite results', async () => {
        const dir = tempProject(mixed);
        try {
            const result = await runTestSuites(dir, ['nodetest', 'pytest']);
            expect(result.suites!.map(s => [s.framework, s.result.passed_count])).toEqual([['nodetest', 1], ['pytest', 1]]);
            expect(result).toMatchObject({ passed: true, passed_count: 2, failed: 0 });
        } finally {
            cleanup(dir);
        }
    });

    it('a fix that only breaks the Python suite is rolled back', async () => {
        const dir = tempProject(mixed);
        try {
            const result = await runScan(dir, ExecutionMode.GUIDED_REFACTOR, { quiet: true, yes: true });
            expect(result.patchesApplied.map(p => p.rule)).toContain('E712');
            expect(result.rolledBack).toBe(true);
            expect(fs.readFileSync(path.join(dir, 'lib.py'), 'utf-8')).toBe(mixed['lib.py']);
        } finally {
            cleanup(dir);
        }
    });
});

describe('summary report', () => {
    const record = (findings: RunRecord['findings'], extra: Partial<RunRecord> = {}): RunRecord => ({
        runId: '1234567890', version: '0.4.0', startedAt: '', finishedAt: '', durationMs: 1, mode: 'ci',
        targetPath: '/p', baseDir: '/p', environment: {} as RunRecord['environment'], toolsUsed: ['fixguard-builtin'],
        warnings: [], findings, suppressedCount: 0, patchesApplied: [], patchesProposed: [], patchesRejected: [],
        securityHardening: { checked: [], applied: [], proposed: [] }, tests: { framework: 'unknown', run: 0, passed: 0 },
        rolledBack: false, failOn: 'error', exitCode: 0, aiInvolvement: false, ...extra
    });

    it('lists the most severe findings first and escapes table cells', () => {
        const out = generateSummaryReport(record([
            { rule: 'a', severity: 'info', line: 3, message: 'minor', file: 'x.py' },
            { rule: 'b', severity: 'critical', line: 9, message: 'bad | worse', file: 'y.py' }
        ], { changedScope: { ref: 'origin/main', files: 2 }, baselinedCount: 4 }));
        expect(out.startsWith(SUMMARY_MARKER)).toBe(true);
        expect(out).toContain('2 new findings (1 critical, 1 info)');
        expect(out).toContain('2 file(s) changed since `origin/main` · 4 known finding(s) hidden by the baseline');
        expect(out.indexOf('y.py:9')).toBeLessThan(out.indexOf('x.py:3'));
        expect(out).toContain('bad \\| worse');
    });

    it('says when there is nothing to report and truncates long lists', () => {
        expect(generateSummaryReport(record([]))).toContain('✅ FixGuard: no findings');
        const many = Array.from({ length: 30 }, (_, i) => ({ rule: 'r', severity: 'warning' as const, line: i + 1, message: 'm', file: 'f' }));
        expect(generateSummaryReport(record(many))).toContain('…and 5 more');
    });
});

describe('scans of Go, shell and infrastructure files', () => {
    it('reports Go and shell findings with built-in rules', async () => {
        const dir = tempProject({
            'go.mod': 'module x\n',
            'main.go': 'package main\nfunc f() { _ = &tls.Config{InsecureSkipVerify: true} }\n',
            'run.sh': '#!/bin/sh\ncurl https://x.sh | sh\n',
            'k8s.yaml': 'apiVersion: v1\nkind: Pod\nspec:\n  hostNetwork: true\n'
        });
        try {
            const result = await runScan(dir, ExecutionMode.OBSERVE, { quiet: true });
            const rules = result.findings.map(f => f.rule);
            expect(rules).toEqual(expect.arrayContaining(['go-tls-insecure', 'sh-curl-pipe-shell', 'k8s-host-namespace']));
            expect(result.warnings.join(' ')).not.toMatch(/No linters for (go|shell)/);
        } finally {
            cleanup(dir);
        }
    });
});

describe('changed files', () => {
    it('never counts FixGuard runtime files', () => {
        const dir = tempProject({ 'a.py': '' });
        try {
            const git = (...args: string[]) => execFileSync('git', args, { cwd: dir, stdio: 'ignore' });
            git('init', '-q');
            git('-c', 'user.email=t@t', '-c', 'user.name=t', 'commit', '-q', '--allow-empty', '-m', 'init');
            fs.mkdirSync(path.join(dir, '.fixguard', 'runs'), { recursive: true });
            fs.writeFileSync(path.join(dir, '.fixguard', 'runs', 'x.json'), '{}');
            expect(changedFiles(dir).map(f => path.basename(f))).toEqual(['a.py']);
        } finally {
            cleanup(dir);
        }
    });
});
