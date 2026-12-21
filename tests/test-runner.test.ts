import {
    detectTestFramework,
    hasNpmTestScript,
    parseGoTestOutput,
    parseJestOutput,
    parseMochaOutput,
    parsePytestOutput,
    parseTestOutput,
    stripAnsi
} from '../src/testing/test-runner';
import { cleanup, tempProject } from './helpers';

const empty = (code = 0) => ({ passed: code === 0, total: 0, passed_count: 0, failed: 0, skipped: 0, failures: [], duration: 0 });

describe('pytest parsing', () => {
    it('reads counts in any order (failed before passed)', () => {
        const out = 'F.\nFAILED tests/test_calc.py::test_sub - assert 3 == 2\n1 failed, 2 passed, 1 skipped in 0.02s\n';
        const r = parsePytestOutput(out, '', 1, empty(1));
        expect(r.failed).toBe(1);
        expect(r.passed_count).toBe(2);
        expect(r.skipped).toBe(1);
        expect(r.passed).toBe(false);
        expect(r.failures[0]).toMatchObject({ testName: 'tests/test_calc.py::test_sub', file: 'tests/test_calc.py', error: 'assert 3 == 2' });
    });

    it('treats collection errors as failures', () => {
        const r = parsePytestOutput('ERROR tests/test_x.py\n1 error in 0.1s\n', '', 2, empty(2));
        expect(r.passed).toBe(false);
        expect(r.failed).toBe(1);
    });

    it('passes on success and when no tests were collected', () => {
        expect(parsePytestOutput('3 passed in 0.1s', '', 0, empty()).passed).toBe(true);
        expect(parsePytestOutput('no tests ran in 0.01s', '', 5, empty(5)).passed).toBe(true);
    });

    it('ignores ANSI colour codes', () => {
        const coloured = '\u001b[31mFAILED\u001b[0m tests/t.py::\u001b[1mtest_a\u001b[0m - boom\n\u001b[31m1 failed\u001b[0m, \u001b[32m1 passed\u001b[0m\n';
        const r = parseTestOutput(coloured, '', 1, 'pytest');
        expect(r.failed).toBe(1);
        expect(r.failures[0].testName).toBe('tests/t.py::test_a');
        expect(stripAnsi('\u001b[1mbold\u001b[0m')).toBe('bold');
    });
});

describe('jest / vitest parsing', () => {
    const json = JSON.stringify({
        success: false, numTotalTests: 3, numPassedTests: 2, numFailedTests: 1, numPendingTests: 0,
        testResults: [{
            name: '/p/__tests__/math.test.ts', status: 'failed',
            assertionResults: [
                { status: 'passed', fullName: 'adds' },
                { status: 'failed', fullName: 'subtracts', failureMessages: ['Expected 2, received 3'] }
            ]
        }]
    });

    it('reads counts and failures', () => {
        const r = parseJestOutput(json, '', 1, empty(1));
        expect(r).toMatchObject({ total: 3, passed_count: 2, failed: 1, passed: false });
        expect(r.failures[0]).toMatchObject({ testName: 'subtracts', file: '/p/__tests__/math.test.ts' });
    });

    it('reports suites that fail to compile', () => {
        const broken = JSON.stringify({ success: false, numTotalTests: 0, numFailedTests: 0, testResults: [{ name: '/p/a.test.ts', status: 'failed', message: 'SyntaxError' }] });
        const r = parseJestOutput(broken, '', 1, empty(1));
        expect(r.passed).toBe(false);
        expect(r.failures[0].error).toBe('SyntaxError');
    });

    it('falls back to generic parsing for non-JSON output', () => {
        const r = parseTestOutput('Tests: 1 failed, 4 passed', '', 1, 'jest');
        expect(r.passed).toBe(false);
        expect(r.failed).toBe(1);
    });
});

describe('mocha and go parsing', () => {
    it('parses mocha JSON', () => {
        const out = 'noise\n' + JSON.stringify({ stats: { tests: 2, passes: 1, failures: 1, pending: 0 }, failures: [{ fullTitle: 'x fails', file: '/t.js', err: { message: 'nope' } }] });
        const r = parseMochaOutput(out, '', 1, empty(1));
        expect(r).toMatchObject({ total: 2, failed: 1, passed: false });
        expect(r.failures[0]).toMatchObject({ testName: 'x fails', error: 'nope' });
    });

    it('parses go test -json', () => {
        const lines = [
            { Action: 'run', Package: 'p', Test: 'TestA' },
            { Action: 'pass', Package: 'p', Test: 'TestA' },
            { Action: 'output', Package: 'p', Test: 'TestB', Output: 'want 2 got 3\n' },
            { Action: 'fail', Package: 'p', Test: 'TestB' }
        ].map(l => JSON.stringify(l)).join('\n');
        const r = parseGoTestOutput(lines, '', 1, empty(1));
        expect(r).toMatchObject({ passed_count: 1, failed: 1, passed: false });
        expect(r.failures[0].error).toContain('want 2 got 3');
    });
});

describe('framework detection', () => {
    it('detects frameworks from project files', () => {
        const jest = tempProject({ 'package.json': JSON.stringify({ devDependencies: { jest: '29' } }) });
        const py = tempProject({ 'tests/test_a.py': 'def test_a(): pass\n' });
        const npm = tempProject({ 'package.json': JSON.stringify({ scripts: { test: 'node t.js' } }) });
        const placeholder = tempProject({ 'package.json': JSON.stringify({ scripts: { test: 'echo "Error: no test specified" && exit 1' } }) });
        try {
            expect(detectTestFramework(jest)).toBe('jest');
            expect(detectTestFramework(py)).toBe('pytest');
            expect(detectTestFramework(npm)).toBe('npm');
            expect(hasNpmTestScript(placeholder)).toBe(false);
            expect(detectTestFramework(placeholder)).toBe('unknown');
        } finally {
            [jest, py, npm, placeholder].forEach(cleanup);
        }
    });
});
