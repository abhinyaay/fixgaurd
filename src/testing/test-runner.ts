/**
 * Test Runner - Execute tests and parse results
 * 
 * Supports:
 * - npm test (Jest, Mocha, Vitest)
 * - pytest
 * - go test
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
}

export interface TestFailure {
    testName: string;
    file: string;
    error: string;
    expected?: string;
    actual?: string;
    stackTrace?: string;
}

export type TestFramework = 'jest' | 'mocha' | 'vitest' | 'pytest' | 'gotest' | 'unknown';

/**
 * Detect the test framework in a project
 */
export function detectTestFramework(targetPath: string): TestFramework {
    const packageJsonPath = path.join(targetPath, 'package.json');

    // Check Node.js projects
    if (fs.existsSync(packageJsonPath)) {
        try {
            const pkg = JSON.parse(fs.readFileSync(packageJsonPath, 'utf-8'));
            const deps = { ...pkg.dependencies, ...pkg.devDependencies };

            if (deps['jest'] || deps['@jest/core']) return 'jest';
            if (deps['vitest']) return 'vitest';
            if (deps['mocha']) return 'mocha';
        } catch {
            // Ignore parse errors
        }
    }

    // Check Python projects
    if (fs.existsSync(path.join(targetPath, 'pytest.ini')) ||
        fs.existsSync(path.join(targetPath, 'pyproject.toml')) ||
        fs.existsSync(path.join(targetPath, 'conftest.py'))) {
        return 'pytest';
    }

    // Check Go projects
    if (fs.existsSync(path.join(targetPath, 'go.mod'))) {
        return 'gotest';
    }

    return 'unknown';
}

/**
 * Get the test command for a framework
 */
export function getTestCommand(framework: TestFramework): { command: string; args: string[] } {
    switch (framework) {
        case 'jest':
            return { command: 'npx', args: ['jest', '--json', '--outputFile=.prooffix/test-results.json'] };
        case 'vitest':
            return { command: 'npx', args: ['vitest', 'run', '--reporter=json'] };
        case 'mocha':
            return { command: 'npx', args: ['mocha', '--reporter', 'json'] };
        case 'pytest':
            return { command: 'pytest', args: ['--tb=short', '-q'] };
        case 'gotest':
            return { command: 'go', args: ['test', '-json', './...'] };
        default:
            return { command: 'npm', args: ['test'] };
    }
}

/**
 * Run tests and return results
 */
export async function runTests(targetPath: string, framework?: TestFramework): Promise<TestResult> {
    const detectedFramework = framework || detectTestFramework(targetPath);
    const { command, args } = getTestCommand(detectedFramework);

    logger.debug('Running tests', { framework: detectedFramework, command, args });

    const startTime = Date.now();

    return new Promise((resolve) => {
        const proc = spawn(command, args, {
            cwd: targetPath,
            shell: true
        });

        let stdout = '';
        let stderr = '';

        proc.stdout?.on('data', (data) => {
            stdout += data.toString();
        });

        proc.stderr?.on('data', (data) => {
            stderr += data.toString();
        });

        proc.on('close', (code) => {
            const duration = Date.now() - startTime;
            const result = parseTestOutput(stdout, stderr, code || 0, detectedFramework);
            result.duration = duration;

            logger.debug('Test run complete', {
                passed: result.passed,
                total: result.total,
                failed: result.failed
            });

            resolve(result);
        });

        proc.on('error', (error) => {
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

/**
 * Parse test output based on framework
 */
function parseTestOutput(stdout: string, stderr: string, exitCode: number, framework: TestFramework): TestResult {
    const baseResult: TestResult = {
        passed: exitCode === 0,
        total: 0,
        passed_count: 0,
        failed: 0,
        skipped: 0,
        failures: [],
        duration: 0
    };

    try {
        switch (framework) {
            case 'jest':
                return parseJestOutput(stdout, baseResult);
            case 'pytest':
                return parsePytestOutput(stdout, stderr, baseResult);
            default:
                return parseGenericOutput(stdout, stderr, exitCode, baseResult);
        }
    } catch {
        // Fallback to basic parsing
        return parseGenericOutput(stdout, stderr, exitCode, baseResult);
    }
}

/**
 * Parse Jest JSON output
 */
function parseJestOutput(stdout: string, base: TestResult): TestResult {
    try {
        const jsonMatch = stdout.match(/\{[\s\S]*\}/);
        if (!jsonMatch) return base;

        const json = JSON.parse(jsonMatch[0]);

        base.total = json.numTotalTests || 0;
        base.passed_count = json.numPassedTests || 0;
        base.failed = json.numFailedTests || 0;
        base.skipped = json.numPendingTests || 0;
        base.passed = json.success || (base.failed === 0);

        // Extract failures
        if (json.testResults) {
            for (const result of json.testResults) {
                for (const assertion of result.assertionResults || []) {
                    if (assertion.status === 'failed') {
                        base.failures.push({
                            testName: assertion.fullName || assertion.title,
                            file: result.name,
                            error: assertion.failureMessages?.join('\n') || 'Test failed'
                        });
                    }
                }
            }
        }
    } catch {
        // Parsing failed, return base
    }

    return base;
}

/**
 * Parse pytest output
 */
function parsePytestOutput(stdout: string, stderr: string, base: TestResult): TestResult {
    const combined = stdout + stderr;

    // Parse summary line: "5 passed, 2 failed, 1 skipped"
    const summaryMatch = combined.match(/(\d+)\s+passed(?:,\s*(\d+)\s+failed)?(?:,\s*(\d+)\s+skipped)?/);
    if (summaryMatch) {
        base.passed_count = parseInt(summaryMatch[1], 10) || 0;
        base.failed = parseInt(summaryMatch[2], 10) || 0;
        base.skipped = parseInt(summaryMatch[3], 10) || 0;
        base.total = base.passed_count + base.failed + base.skipped;
        base.passed = base.failed === 0;
    }

    // Extract failure messages
    const failureBlocks = combined.split(/FAILED\s+/);
    for (let i = 1; i < failureBlocks.length; i++) {
        const block = failureBlocks[i];
        const testNameMatch = block.match(/^([^\s]+)/);
        if (testNameMatch) {
            base.failures.push({
                testName: testNameMatch[1],
                file: testNameMatch[1].split('::')[0],
                error: block.substring(0, 500)
            });
        }
    }

    return base;
}

/**
 * Generic output parser (fallback)
 */
function parseGenericOutput(stdout: string, stderr: string, exitCode: number, base: TestResult): TestResult {
    const combined = stdout + stderr;

    base.passed = exitCode === 0;

    // Try to extract numbers from common patterns
    const passMatch = combined.match(/(\d+)\s+(?:tests?\s+)?pass(?:ed|ing)?/i);
    const failMatch = combined.match(/(\d+)\s+(?:tests?\s+)?fail(?:ed|ing)?/i);

    if (passMatch) base.passed_count = parseInt(passMatch[1], 10);
    if (failMatch) base.failed = parseInt(failMatch[1], 10);

    base.total = base.passed_count + base.failed;

    // If there's a non-zero exit code and we found no failures, add a generic one
    if (exitCode !== 0 && base.failures.length === 0) {
        base.failures.push({
            testName: 'Unknown',
            file: '',
            error: combined.substring(0, 1000)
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
    const fileName = path.basename(targetFile).replace(/\.(ts|js|py)$/, '');

    let testFileName: string;
    let testPath: string;

    switch (framework) {
        case 'jest':
        case 'vitest':
        case 'mocha':
            if (!fs.existsSync(testDir)) {
                fs.mkdirSync(testDir, { recursive: true });
            }
            testFileName = `${fileName}.test.ts`;
            testPath = path.join(testDir, testFileName);
            break;
        case 'pytest':
            testFileName = `test_${fileName}.py`;
            testPath = path.join(targetPath, 'tests', testFileName);
            if (!fs.existsSync(path.dirname(testPath))) {
                fs.mkdirSync(path.dirname(testPath), { recursive: true });
            }
            break;
        default:
            testFileName = `${fileName}.test.js`;
            testPath = path.join(testDir, testFileName);
            if (!fs.existsSync(testDir)) {
                fs.mkdirSync(testDir, { recursive: true });
            }
    }

    fs.writeFileSync(testPath, testCode);
    logger.info('Test file written', { path: testPath });

    return testPath;
}
