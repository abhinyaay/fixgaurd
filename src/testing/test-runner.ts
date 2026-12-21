/**
 * Test Runner - Execute tests and parse results
 *
 * Supports:
 * - Jest, Vitest, Mocha (JSON reporters)
 * - pytest
 * - go test (-json)
 * - Node's built-in runner (node --test, spec or TAP output)
 * - any `npm test` script (generic parsing)
 */

import { spawn } from 'child_process';
import * as fs from 'fs';
import * as path from 'path';
import { logger } from '../logging/logger';

export interface TestResult {
    passed: boolean;
    total: number;
    passed_count: number;
    failed: number;
    skipped: number;
    failures: TestFailure[];
    duration: number;
    /** Raw output tail, useful when parsing fails */
    output?: string;
    /** Per-suite results when a project has several test suites */
    suites?: Array<{ framework: TestFramework; result: TestResult }>;
}

export interface TestFailure {
    testName: string;
    file: string;
    error: string;
    expected?: string;
    actual?: string;
    stackTrace?: string;
}

export type TestFramework = 'jest' | 'mocha' | 'vitest' | 'pytest' | 'gotest' | 'nodetest' | 'npm' | 'unknown';

const JEST_RESULTS_FILE = path.join('.fixguard', 'test-results.json');
const DEFAULT_TEST_TIMEOUT_MS = 15 * 60 * 1000;

function readPackageJson(targetPath: string): Record<string, any> | null {
    const packageJsonPath = path.join(targetPath, 'package.json');
    if (!fs.existsSync(packageJsonPath)) return null;
    try {
        return JSON.parse(fs.readFileSync(packageJsonPath, 'utf-8'));
    } catch {
        return null;
    }
}

/** True when package.json has a real (non-placeholder) test script. */
export function hasNpmTestScript(targetPath: string): boolean {
    const script: string | undefined = readPackageJson(targetPath)?.scripts?.test;
    return !!script && !/no test specified/i.test(script);
}

/**
 * Detect the test framework in a project
 */
export function detectTestFramework(targetPath: string): TestFramework {
    return detectTestFrameworks(targetPath)[0] || 'unknown';
}

/**
 * Every test suite in a project, in a stable order (JavaScript, Python, Go).
 * A repository with both a Jest and a pytest suite gets both verified.
 */
export function detectTestFrameworks(targetPath: string): TestFramework[] {
    const found: TestFramework[] = [];
    const pkg = readPackageJson(targetPath);

    if (pkg) {
        const deps = { ...pkg.dependencies, ...pkg.devDependencies };
        if (deps['jest'] || deps['@jest/core'] || deps['ts-jest']) found.push('jest');
        else if (deps['vitest']) found.push('vitest');
        else if (deps['mocha']) found.push('mocha');
        else if (hasNpmTestScript(targetPath)) {
            found.push(/\bnode\b[^&|;]*--test\b/.test(String(pkg.scripts?.test)) ? 'nodetest' : 'npm');
        }
    }

    // Python projects
    if (fs.existsSync(path.join(targetPath, 'pytest.ini')) ||
        fs.existsSync(path.join(targetPath, 'conftest.py')) ||
        fs.existsSync(path.join(targetPath, 'tests')) && hasPythonTests(path.join(targetPath, 'tests')) ||
        pyprojectMentionsPytest(targetPath)) {
        // An npm script that already runs pytest would run it twice
        if (!/pytest/.test(String(pkg?.scripts?.test || ''))) found.push('pytest');
    }

    // Go projects
    if (fs.existsSync(path.join(targetPath, 'go.mod'))) {
        found.push('gotest');
    }

    return found;
}

function hasPythonTests(dir: string): boolean {
    try {
        return fs.readdirSync(dir).some(f => /^test_.*\.py$|_test\.py$/.test(f));
    } catch {
        return false;
    }
}

function pyprojectMentionsPytest(targetPath: string): boolean {
    const pyproject = path.join(targetPath, 'pyproject.toml');
    return fs.existsSync(pyproject) && /pytest/.test(fs.readFileSync(pyproject, 'utf-8'));
}

/**
 * Get the test command for a framework
 */
export function getTestCommand(framework: TestFramework, python = process.env.FIXGUARD_PYTHON || 'python3'): { command: string; args: string[] } {
    switch (framework) {
        case 'jest':
            return { command: 'npx', args: ['--no-install', 'jest', '--json', `--outputFile=${JEST_RESULTS_FILE}`] };
        case 'vitest':
            return { command: 'npx', args: ['--no-install', 'vitest', 'run', '--reporter=json'] };
        case 'mocha':
            return { command: 'npx', args: ['--no-install', 'mocha', '--reporter', 'json'] };
        case 'pytest':
            return { command: python, args: ['-m', 'pytest', '--tb=short', '-q', '-rfE', '--color=no', '-p', 'no:cacheprovider'] };
        case 'gotest':
            return { command: 'go', args: ['test', '-json', './...'] };
        default:
            return { command: 'npm', args: ['test', '--silent'] };
    }
}

/**
 * Run several test suites and combine them. Counts are summed; the combined
 * run passes only if every suite passes. `suites` keeps each result so
 * verification can compare suite by suite.
 */
export async function runTestSuites(targetPath: string, frameworks: TestFramework[], timeoutMs = DEFAULT_TEST_TIMEOUT_MS): Promise<TestResult> {
    if (frameworks.length === 1) {
        const single = await runTests(targetPath, frameworks[0], timeoutMs);
        return { ...single, suites: [{ framework: frameworks[0], result: single }] };
    }
    const combined: TestResult = { passed: true, total: 0, passed_count: 0, failed: 0, skipped: 0, failures: [], duration: 0, suites: [] };
    for (const framework of frameworks) {
        const result = await runTests(targetPath, framework, timeoutMs);
        combined.passed = combined.passed && result.passed;
        combined.total += result.total;
        combined.passed_count += result.passed_count;
        combined.failed += result.failed;
        combined.skipped += result.skipped;
        combined.duration += result.duration;
        combined.failures.push(...result.failures.map(f => ({ ...f, testName: `[${framework}] ${f.testName}` })));
        combined.suites!.push({ framework, result });
    }
    return combined;
}

/**
 * Run tests and return results
 */
export async function runTests(targetPath: string, framework?: TestFramework, timeoutMs = DEFAULT_TEST_TIMEOUT_MS): Promise<TestResult> {
    const detectedFramework = framework || detectTestFramework(targetPath);
    const { command, args } = getTestCommand(detectedFramework);

    logger.debug('Running tests', { framework: detectedFramework, command, args });

    if (detectedFramework === 'jest') {
        fs.mkdirSync(path.join(targetPath, '.fixguard'), { recursive: true });
        fs.rmSync(path.join(targetPath, JEST_RESULTS_FILE), { force: true });
    }

    const startTime = Date.now();

    return new Promise((resolve) => {
        const proc = spawn(command, args, {
            cwd: targetPath,
            shell: process.platform === 'win32',
            env: withoutColor({ ...process.env, CI: 'true', NO_COLOR: '1' })
        });

        let stdout = '';
        let stderr = '';
        const timer = setTimeout(() => proc.kill(), timeoutMs);

        proc.stdout?.on('data', (data) => { stdout += data.toString(); });
        proc.stderr?.on('data', (data) => { stderr += data.toString(); });

        proc.on('close', (code) => {
            clearTimeout(timer);
            let jestJson: string | undefined;
            if (detectedFramework === 'jest') {
                const resultsPath = path.join(targetPath, JEST_RESULTS_FILE);
                if (fs.existsSync(resultsPath)) jestJson = fs.readFileSync(resultsPath, 'utf-8');
            }
            const result = parseTestOutput(jestJson ?? stdout, stderr, code ?? 1, detectedFramework);
            result.duration = Date.now() - startTime;
            result.output = stripAnsi(stdout + stderr).slice(-4000);

            logger.debug('Test run complete', {
                passed: result.passed,
                total: result.total,
                failed: result.failed
            });

            resolve(result);
        });

        proc.on('error', (error) => {
            clearTimeout(timer);
            logger.error('Test execution failed', { error: error.message });
            resolve({
                passed: false,
                total: 0,
                passed_count: 0,
                failed: 0,
                skipped: 0,
                failures: [{
                    testName: 'Test Execution',
                    file: '',
                    error: error.message
                }],
                duration: Date.now() - startTime
            });
        });
    });
}

function withoutColor(env: NodeJS.ProcessEnv): NodeJS.ProcessEnv {
    // Several tools treat FORCE_COLOR as "on" whatever its value
    delete env.FORCE_COLOR;
    return env;
}

// eslint-disable-next-line no-control-regex
const ANSI_RE = /\u001b\[[0-9;?]*[A-Za-z]/g;

export function stripAnsi(text: string): string {
    return text.replace(ANSI_RE, '');
}

function emptyResult(exitCode: number): TestResult {
    return {
        passed: exitCode === 0,
        total: 0,
        passed_count: 0,
        failed: 0,
        skipped: 0,
        failures: [],
        duration: 0
    };
}

/**
 * Parse test output based on framework
 */
export function parseTestOutput(rawStdout: string, rawStderr: string, exitCode: number, framework: TestFramework): TestResult {
    const base = emptyResult(exitCode);
    const stdout = stripAnsi(rawStdout);
    const stderr = stripAnsi(rawStderr);
    try {
        switch (framework) {
            case 'jest':
            case 'vitest':
                return parseJestOutput(stdout, stderr, exitCode, base);
            case 'mocha':
                return parseMochaOutput(stdout, stderr, exitCode, base);
            case 'pytest':
                return parsePytestOutput(stdout, stderr, exitCode, base);
            case 'gotest':
                return parseGoTestOutput(stdout, stderr, exitCode, base);
            case 'nodetest':
                return parseNodeTestOutput(stdout, stderr, exitCode, base);
            default:
                return parseGenericOutput(stdout, stderr, exitCode, base);
        }
    } catch {
        return parseGenericOutput(stdout, stderr, exitCode, emptyResult(exitCode));
    }
}

/** Extract the outermost JSON object from text that may contain other output. */
function extractJson(text: string): any | null {
    const start = text.indexOf('{');
    const end = text.lastIndexOf('}');
    if (start === -1 || end <= start) return null;
    try {
        return JSON.parse(text.slice(start, end + 1));
    } catch {
        return null;
    }
}

/**
 * Parse Jest / Vitest JSON output (same schema)
 */
export function parseJestOutput(stdout: string, stderr: string, exitCode: number, base: TestResult): TestResult {
    const json = extractJson(stdout);
    if (!json || typeof json.numTotalTests !== 'number') {
        return parseGenericOutput(stdout, stderr, exitCode, base);
    }

    base.total = json.numTotalTests || 0;
    base.passed_count = json.numPassedTests || 0;
    base.failed = json.numFailedTests || 0;
    base.skipped = (json.numPendingTests || 0) + (json.numTodoTests || 0);
    // A suite that fails to compile has no failed *tests* but success=false
    base.passed = json.success === true && base.failed === 0 && exitCode === 0;

    for (const suite of json.testResults || []) {
        let suiteHasFailure = false;
        for (const assertion of suite.assertionResults || []) {
            if (assertion.status === 'failed') {
                suiteHasFailure = true;
                base.failures.push({
                    testName: assertion.fullName || assertion.title,
                    file: suite.name,
                    error: (assertion.failureMessages || []).join('\n') || 'Test failed'
                });
            }
        }
        if (!suiteHasFailure && suite.status === 'failed' && suite.message) {
            base.failures.push({ testName: `Test suite failed to run`, file: suite.name, error: suite.message });
        }
    }
    return base;
}

/**
 * Parse Mocha JSON reporter output
 */
export function parseMochaOutput(stdout: string, stderr: string, exitCode: number, base: TestResult): TestResult {
    const json = extractJson(stdout);
    if (!json || !json.stats) {
        return parseGenericOutput(stdout, stderr, exitCode, base);
    }
    base.total = json.stats.tests || 0;
    base.passed_count = json.stats.passes || 0;
    base.failed = json.stats.failures || 0;
    base.skipped = json.stats.pending || 0;
    base.passed = base.failed === 0 && exitCode === 0;
    for (const failure of json.failures || []) {
        base.failures.push({
            testName: failure.fullTitle || failure.title,
            file: failure.file || '',
            error: failure.err?.message || 'Test failed',
            expected: failure.err?.expected,
            actual: failure.err?.actual,
            stackTrace: failure.err?.stack
        });
    }
    return base;
}

/**
 * Parse pytest output. pytest prints counts in varying order, e.g.
 * "1 failed, 2 passed, 1 skipped in 0.12s", so each count is read on its own.
 */
export function parsePytestOutput(stdout: string, stderr: string, exitCode: number, base: TestResult): TestResult {
    const combined = stdout + '\n' + stderr;
    const lines = combined.split('\n');
    const summary = [...lines].reverse().find(l => /\d+\s+(passed|failed|error|errors|skipped)\b/.test(l)) || '';

    const count = (word: string) => {
        const match = summary.match(new RegExp(`(\\d+)\\s+${word}\\b`));
        return match ? parseInt(match[1], 10) : 0;
    };

    const errors = count('errors?');
    base.passed_count = count('passed');
    base.failed = count('failed') + errors;
    base.skipped = count('skipped') + count('xfailed');
    base.total = base.passed_count + base.failed + base.skipped;
    // exit code 5 = no tests collected
    base.passed = (exitCode === 0 || exitCode === 5) && base.failed === 0;

    // "FAILED tests/test_x.py::test_name - AssertionError: ..."
    for (const line of lines) {
        const match = line.match(/^(?:FAILED|ERROR)\s+(\S+?)(?:\s+-\s+(.*))?$/);
        if (match) {
            base.failures.push({
                testName: match[1],
                file: match[1].split('::')[0],
                error: match[2] || 'Test failed'
            });
        }
    }

    if (!base.passed && base.failures.length === 0 && exitCode !== 0 && exitCode !== 5) {
        base.failures.push({ testName: 'pytest', file: '', error: combined.trim().slice(-1000) });
    }
    return base;
}

/**
 * Parse `go test -json` output
 */
export function parseGoTestOutput(stdout: string, stderr: string, exitCode: number, base: TestResult): TestResult {
    const outputs = new Map<string, string>();
    for (const line of stdout.split('\n')) {
        if (!line.trim().startsWith('{')) continue;
        let event: any;
        try {
            event = JSON.parse(line);
        } catch {
            continue;
        }
        if (!event.Test) continue;
        const key = `${event.Package}/${event.Test}`;
        if (event.Action === 'output') outputs.set(key, (outputs.get(key) || '') + event.Output);
        if (event.Action === 'pass') base.passed_count++;
        if (event.Action === 'skip') base.skipped++;
        if (event.Action === 'fail') {
            base.failed++;
            base.failures.push({ testName: event.Test, file: event.Package, error: outputs.get(key) || 'Test failed' });
        }
    }
    base.total = base.passed_count + base.failed + base.skipped;
    base.passed = exitCode === 0 && base.failed === 0;
    if (!base.passed && base.failures.length === 0) {
        base.failures.push({ testName: 'go test', file: '', error: (stderr || stdout).slice(-1000) });
    }
    return base;
}

/**
 * Parse Node's built-in test runner (`node --test`): the spec reporter's
 * "ℹ pass 3" summary or the TAP reporter's "# pass 3".
 */
export function parseNodeTestOutput(stdout: string, stderr: string, exitCode: number, base: TestResult): TestResult {
    const combined = stdout + '\n' + stderr;
    const count = (name: string): number | undefined => {
        const match = combined.match(new RegExp(`^\\s*(?:ℹ|#)\\s*${name}\\s+(\\d+)\\s*$`, 'm'));
        return match ? parseInt(match[1], 10) : undefined;
    };
    const pass = count('pass');
    const fail = count('fail');
    if (pass === undefined && fail === undefined) {
        return parseGenericOutput(stdout, stderr, exitCode, base);
    }
    base.passed_count = pass ?? 0;
    base.failed = fail ?? 0;
    base.skipped = (count('skipped') ?? 0) + (count('todo') ?? 0);
    base.total = count('tests') ?? base.passed_count + base.failed + base.skipped;
    base.passed = exitCode === 0 && base.failed === 0;

    // Spec reporter lists "✖ name (12ms)" under "failing tests"; TAP uses "not ok 1 - name"
    const failing = combined.split('✖ failing tests:')[1] ?? combined;
    const names = new Set<string>();
    for (const match of failing.matchAll(/^\s*✖ (.+?)(?: \([\d.]+m?s\))?\s*$/gm)) names.add(match[1]);
    for (const match of combined.matchAll(/^\s*not ok \d+ - (.+)$/gm)) names.add(match[1].trim());
    for (const name of names) {
        if (name === 'failing tests:') continue;
        base.failures.push({ testName: name, file: '', error: 'Test failed' });
    }
    if (!base.passed && base.failures.length === 0) {
        base.failures.push({ testName: 'node --test', file: '', error: combined.slice(-1000) });
    }
    return base;
}

/**
 * Generic output parser (fallback)
 */
export function parseGenericOutput(stdout: string, stderr: string, exitCode: number, base: TestResult): TestResult {
    const combined = stdout + stderr;

    base.passed = exitCode === 0;

    const passMatch = combined.match(/(\d+)\s+(?:tests?\s+)?pass(?:ed|ing)?/i);
    const failMatch = combined.match(/(\d+)\s+(?:tests?\s+)?fail(?:ed|ing|ures?)?/i);

    if (passMatch) base.passed_count = parseInt(passMatch[1], 10);
    if (failMatch) base.failed = parseInt(failMatch[1], 10);

    // A failing run we could not count still counts as (at least) one failure,
    // so it can never look like a clean "0 failed" baseline.
    if (exitCode !== 0 && base.failed === 0) base.failed = 1;
    base.total = base.passed_count + base.failed;

    if (exitCode !== 0 && base.failures.length === 0) {
        base.failures.push({
            testName: 'Unknown',
            file: '',
            error: combined.slice(-1000)
        });
    }

    return base;
}

/**
 * Write a test file
 */
export async function writeTestFile(
    targetPath: string,
    testCode: string,
    framework: TestFramework,
    targetFile: string
): Promise<string> {
    const testDir = path.join(targetPath, '__tests__');
    const ext = path.extname(targetFile) || '.js';
    const fileName = path.basename(targetFile).replace(/\.(ts|tsx|js|jsx|mjs|cjs|py)$/, '');

    let testPath: string;

    switch (framework) {
        case 'pytest':
            testPath = path.join(targetPath, 'tests', `test_${fileName}.py`);
            break;
        default:
            testPath = path.join(testDir, `${fileName}.test${ext === '.py' ? '.js' : ext}`);
    }

    fs.mkdirSync(path.dirname(testPath), { recursive: true });
    fs.writeFileSync(testPath, testCode);
    logger.info('Test file written', { path: testPath });

    return testPath;
}
