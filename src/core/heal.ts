/**
 * Heal Engine - AI-powered test-fix loop
 *
 * Loop:
 * 1. Run existing tests
 * 2. If all pass -> done
 * 3. For each failing test file -> locate the source file it tests,
 *    ask the AI for a fixed version of that source file
 * 4. Apply the fix (backed up in the run's snapshot)
 * 5. Repeat until tests pass or max iterations
 *
 * If the suite ends up worse than it started, every AI change is rolled
 * back automatically. Any run can also be undone with `fixguard rollback`.
 */

import * as fs from 'fs';
import * as path from 'path';
import chalk from 'chalk';
import ora from 'ora';
import { findFiles } from './walk';
import { logger } from '../logging/logger';
import { baseDirFor, createSnapshot, revertToSnapshot, writeFileWithBackup } from '../snapshots/snapshot';
import { detectEnvironment } from '../detection/detector';
import {
    AIProvider,
    AIProviderConfig,
    API_KEY_ENV,
    DEFAULT_MODELS,
    ProviderName,
    createAIProvider,
    getAllSetupInstructions,
    getSetupInstructions
} from '../ai/ai-provider';
import { runTests, detectTestFramework, TestFailure, TestResult } from '../testing/test-runner';
import { colorizeDiff } from '../cli/prompt';

export interface HealOptions {
    maxIterations: number;
    aiProvider: AIProviderConfig;
    dryRun: boolean;
    generateTests: boolean;
    /** Keep AI changes even if the test suite got worse */
    keepChanges?: boolean;
}

export interface HealResult {
    success: boolean;
    iterations: number;
    testsGenerated: number;
    fixesApplied: number;
    finalTestResult: TestResult | null;
    runId?: string;
    rolledBack?: boolean;
    error?: string;
}

const TEST_FILE_RE = /(\.(test|spec)\.[cm]?[jt]sx?$)|(^test_.*\.py$)|(_test\.py$)|(_test\.go$)/;

/**
 * Map a test file to the source file it exercises.
 * e.g. __tests__/math.test.ts -> src/math.ts, tests/test_utils.py -> utils.py
 */
export async function resolveSourceFile(testFile: string, baseDir: string): Promise<string | null> {
    const absoluteTest = path.isAbsolute(testFile) ? testFile : path.join(baseDir, testFile);
    const base = path.basename(absoluteTest);
    if (!TEST_FILE_RE.test(base)) {
        // Not a test file (e.g. a failure reported inside a source module)
        return fs.existsSync(absoluteTest) ? absoluteTest : null;
    }

    const sourceName = base
        .replace(/\.(test|spec)(\.[cm]?[jt]sx?)$/, '$2')
        .replace(/^test_(.*\.py)$/, '$1')
        .replace(/_test\.py$/, '.py')
        .replace(/_test\.go$/, '.go');
    const stem = sourceName.replace(/\.[^.]+$/, '');
    const testDir = path.dirname(absoluteTest);
    const parentDir = path.dirname(testDir);
    const exts = /\.py$/.test(sourceName) ? ['.py'] : /\.go$/.test(sourceName) ? ['.go'] : ['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs'];

    const candidates: string[] = [];
    for (const ext of exts) {
        candidates.push(
            path.join(testDir, stem + ext),
            path.join(parentDir, stem + ext),
            path.join(parentDir, 'src', stem + ext),
            path.join(parentDir, 'lib', stem + ext),
            path.join(baseDir, 'src', stem + ext),
            path.join(baseDir, stem + ext)
        );
    }
    const direct = candidates.find(c => fs.existsSync(c) && !TEST_FILE_RE.test(path.basename(c)));
    if (direct) return direct;

    // Fall back to a unique match anywhere in the project
    const matches = findFiles(`**/${stem}.{${exts.map(e => e.slice(1)).join(',')}}`, {
        cwd: baseDir,
        skipDirs: ['__tests__', 'tests', 'test', 'spec'],
        absolute: true
    }).filter(m => !TEST_FILE_RE.test(path.basename(m)));
    return matches.length === 1 ? matches[0] : null;
}

/**
 * Run the AI heal loop
 */
export async function runHealLoop(
    targetPath: string,
    options: HealOptions
): Promise<HealResult> {
    const absolutePath = path.resolve(targetPath);
    const baseDir = baseDirFor(absolutePath);
    const runId = logger.startRun(baseDir);
    const providerName = options.aiProvider.provider as ProviderName;
    const model = options.aiProvider.model || DEFAULT_MODELS[providerName];

    const result: HealResult = {
        success: false,
        iterations: 0,
        testsGenerated: 0,
        fixesApplied: 0,
        finalTestResult: null,
        runId
    };

    console.log(chalk.blue.bold('\n🔮 FixGuard Heal'));
    console.log(chalk.gray(`   Mode: AI-powered test-fix loop${options.dryRun ? ' (dry run)' : ''}`));
    console.log(chalk.gray(`   Path: ${targetPath}`));
    console.log(chalk.gray(`   Max Iterations: ${options.maxIterations}`));
    console.log(chalk.gray(`   AI Provider: ${providerName} (${model})\n`));

    let baseline: TestResult | null = null;
    const spinner = ora();

    try {
        // Step 1: Detect test framework first - nothing to heal without tests
        const testFramework = detectTestFramework(baseDir);
        if (testFramework === 'unknown') {
            throw new Error('No test suite detected (looked for jest, vitest, mocha, pytest, go test or an npm test script).');
        }

        // Step 2: Snapshot for safety
        spinner.start('Creating safety snapshot...');
        await createSnapshot(runId, absolutePath, 'heal');
        spinner.succeed('Safety snapshot created');

        // Step 3: Initialize AI provider
        spinner.start('Initializing AI provider...');
        let ai: AIProvider;
        try {
            ai = createAIProvider({ ...options.aiProvider, model });
        } catch (error) {
            spinner.fail(error instanceof Error ? error.message : String(error));
            console.log(getSetupInstructions(providerName));
            result.error = error instanceof Error ? error.message : String(error);
            return result;
        }

        if (!(await ai.isAvailable())) {
            spinner.fail(`AI provider '${providerName}' is not available` +
                (providerName === 'ollama' ? ` (is Ollama running and is "${model}" pulled?)` : ''));
            console.log(chalk.yellow('\n⚠ AI provider is not configured or not running.'));
            console.log(providerName === 'ollama' ? getAllSetupInstructions() : getSetupInstructions(providerName));
            result.error = `AI provider '${providerName}' is not available`;
            return result;
        }
        spinner.succeed(`AI provider ready: ${providerName} (${model})`);

        const env = await detectEnvironment(baseDir);
        console.log(chalk.gray(`   Environment: ${env.languages.join(', ')} | Tests: ${testFramework}`));

        // Step 4: The heal loop
        let iteration = 0;
        while (iteration < options.maxIterations) {
            iteration++;
            result.iterations = iteration;
            console.log(chalk.cyan(`\n📍 Iteration ${iteration}/${options.maxIterations}`));

            spinner.start('Running tests...');
            const testResult = await runTests(baseDir, testFramework);
            result.finalTestResult = testResult;
            if (!baseline) baseline = testResult;

            if (testResult.passed) {
                spinner.succeed(chalk.green(`All tests passed! (${testResult.passed_count}/${testResult.total})`));
                result.success = true;
                break;
            }
            spinner.info(`Tests: ${testResult.passed_count} passed, ${testResult.failed} failed`);

            if (testResult.failures.length === 0) {
                console.log(chalk.yellow('   Tests failed but no individual failures could be parsed:'));
                console.log(chalk.gray((testResult.output || '').split('\n').slice(-15).map(l => `   ${l}`).join('\n')));
                break;
            }

            // Group failures by test file: one AI call per source file
            const byFile = new Map<string, TestFailure[]>();
            for (const failure of testResult.failures) {
                byFile.set(failure.file, [...(byFile.get(failure.file) || []), failure]);
            }

            let changedThisIteration = 0;
            for (const [testFile, failures] of byFile) {
                const label = failures.length === 1 ? failures[0].testName : `${failures.length} tests in ${path.basename(testFile)}`;
                console.log(chalk.yellow(`\n   ⚠ Fixing: ${label}`));

                const sourceFile = testFile ? await resolveSourceFile(testFile, baseDir) : null;
                if (!sourceFile) {
                    console.log(chalk.gray(`   Skipping: could not find the source file tested by ${testFile || 'this test'}`));
                    continue;
                }
                const sourceCode = fs.readFileSync(sourceFile, 'utf-8');
                const testPath = path.isAbsolute(testFile) ? testFile : path.join(baseDir, testFile);
                const testCode = testPath !== sourceFile && fs.existsSync(testPath) ? fs.readFileSync(testPath, 'utf-8') : undefined;

                const combined: TestFailure = {
                    testName: label,
                    file: testFile,
                    error: failures.map(f => `● ${f.testName}\n${f.error}`).join('\n\n')
                };

                spinner.start(`AI generating fix for ${path.relative(baseDir, sourceFile)}...`);
                let fix;
                try {
                    fix = await ai.generateFix(combined, sourceCode, { sourceFile, testCode });
                } catch (error) {
                    spinner.fail(`AI request failed: ${error instanceof Error ? error.message : error}`);
                    continue;
                }
                if (!fix || !fix.newContent) {
                    spinner.warn('AI did not return a usable full-file fix');
                    continue;
                }
                spinner.succeed('Fix generated');

                if (options.dryRun) {
                    console.log(chalk.gray(`   [Dry run] Would rewrite ${path.relative(baseDir, sourceFile)}`));
                    console.log(colorizeDiff(simpleDiff(sourceCode, fix.newContent), '     '));
                    continue;
                }

                writeFileWithBackup(runId, sourceFile, fix.newContent);
                result.fixesApplied++;
                changedThisIteration++;
                logger.logPatchApplied(sourceFile, fix.description);
                console.log(chalk.green(`   ✓ Applied fix to ${path.relative(baseDir, sourceFile)}`));
            }

            if (options.dryRun || changedThisIteration === 0) {
                if (!options.dryRun) console.log(chalk.yellow('\n   No fixes could be applied this iteration - stopping.'));
                break;
            }
        }

        if (!result.success && !options.dryRun && result.iterations >= options.maxIterations) {
            console.log(chalk.yellow(`\n⚠ Max iterations (${options.maxIterations}) reached`));
        }

        // Re-run once more if the loop ended right after applying fixes
        if (!result.success && !options.dryRun && result.fixesApplied > 0 && result.iterations >= options.maxIterations) {
            spinner.start('Running tests after final fixes...');
            result.finalTestResult = await runTests(baseDir, testFramework);
            result.success = result.finalTestResult.passed;
            spinner.stop();
        }

        // Roll back if the AI made things worse
        const final = result.finalTestResult;
        if (!result.success && result.fixesApplied > 0 && baseline && final && !options.keepChanges &&
            final.failed > baseline.failed) {
            await revertToSnapshot(runId, baseDir, { force: true });
            result.rolledBack = true;
            console.log(chalk.yellow(`\n⏪ Tests got worse (${baseline.failed} → ${final.failed} failing) - all AI changes were rolled back.`));
        }
    } catch (error) {
        spinner.stop();
        result.error = error instanceof Error ? error.message : String(error);
        logger.error('Heal loop failed', { error: result.error });
        console.error(chalk.red('\n✗ Heal failed:'), result.error);
    } finally {
        logger.endRun();
    }

    // Summary
    console.log(chalk.blue.bold('\n📋 Heal Summary'));
    console.log(chalk.gray(`   Run ID: ${runId}`));
    console.log(chalk.gray(`   Iterations: ${result.iterations}`));
    console.log(chalk.gray(`   Fixes Applied: ${result.fixesApplied}${result.rolledBack ? ' (rolled back)' : ''}`));
    console.log(result.success
        ? chalk.green('   Status: ✓ All tests passing')
        : chalk.yellow('   Status: ⚠ Some tests still failing')
    );
    if (result.fixesApplied > 0 && !result.rolledBack) {
        console.log(chalk.cyan(`\n   Review the changes, or undo them with: fixguard rollback ${runId.slice(0, 8)}`));
    }
    console.log('');

    return result;
}

/** Tiny line diff for dry-run previews (not a minimal diff, just changed lines). */
function simpleDiff(before: string, after: string): string {
    const a = before.split('\n');
    const b = after.split('\n');
    const out: string[] = [];
    const max = Math.max(a.length, b.length);
    for (let i = 0; i < max && out.length < 60; i++) {
        if (a[i] === b[i]) continue;
        if (a[i] !== undefined) out.push(`-${a[i]}`);
        if (b[i] !== undefined) out.push(`+${b[i]}`);
    }
    return out.join('\n');
}

export { API_KEY_ENV };
