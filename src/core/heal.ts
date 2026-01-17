/**
 * Heal Engine - AI-powered test generation and fix loop
 * 
 * Loop:
 * 1. Run existing tests
 * 2. If all pass -> done
 * 3. For each failure -> AI generates fix
 * 4. Apply fix
 * 5. Repeat until pass or max iterations
 */

import * as fs from 'fs';
import * as path from 'path';
import chalk from 'chalk';
import ora from 'ora';
import { logger } from '../logging/logger';
import { createSnapshot, applyPatches } from '../snapshots/snapshot';
import { detectEnvironment } from '../detection/detector';
import {
    AIProvider,
    AIProviderConfig,
    createAIProvider,
    TestFailure,
    getSetupInstructions,
    getAllSetupInstructions
} from '../ai/ai-provider';
import {
    runTests,
    detectTestFramework,
    writeTestFile,
    TestResult,
    TestFramework
} from '../testing/test-runner';
import { Finding, Patch } from '../bridge/bridge';

export interface HealOptions {
    maxIterations: number;
    aiProvider: AIProviderConfig;
    dryRun: boolean;
    generateTests: boolean;
}

export interface HealResult {
    success: boolean;
    iterations: number;
    testsGenerated: number;
    fixesApplied: number;
    finalTestResult: TestResult | null;
    error?: string;
}

/**
 * Run the AI heal loop
 */
export async function runHealLoop(
    targetPath: string,
    options: HealOptions
): Promise<HealResult> {
    const runId = logger.startRun();
    const absolutePath = path.resolve(targetPath);

    const result: HealResult = {
        success: false,
        iterations: 0,
        testsGenerated: 0,
        fixesApplied: 0,
        finalTestResult: null
    };

    console.log(chalk.blue.bold('\n🔮 FixGuard Heal'));
    console.log(chalk.gray(`   Mode: AI-powered test-fix loop`));
    console.log(chalk.gray(`   Path: ${targetPath}`));
    console.log(chalk.gray(`   Max Iterations: ${options.maxIterations}`));
    console.log(chalk.gray(`   AI Provider: ${options.aiProvider.provider}\n`));

    try {
        // Step 1: Create snapshot for safety
        const spinner = ora('Creating safety snapshot...').start();
        await createSnapshot(runId, absolutePath);
        spinner.succeed('Safety snapshot created');

        // Step 2: Initialize AI provider
        spinner.start('Initializing AI provider...');
        const ai = createAIProvider(options.aiProvider);

        const available = await ai.isAvailable();
        if (!available) {
            spinner.fail(`AI provider '${options.aiProvider.provider}' is not available`);

            // Show setup instructions
            console.log(chalk.yellow('\n⚠ AI provider is not configured or not running.'));
            console.log(getAllSetupInstructions());

            result.error = `AI provider '${options.aiProvider.provider}' is not available`;
            return result;
        }
        spinner.succeed(`AI provider ready: ${options.aiProvider.provider}`);

        // Step 3: Detect environment and test framework
        spinner.start('Detecting environment...');
        const env = await detectEnvironment(absolutePath);
        const testFramework = detectTestFramework(absolutePath);
        spinner.succeed(`Environment: ${env.languages.join(', ')} | Tests: ${testFramework}`);

        // Step 4: Start the heal loop
        let iteration = 0;

        while (iteration < options.maxIterations) {
            iteration++;
            result.iterations = iteration;

            console.log(chalk.cyan(`\n📍 Iteration ${iteration}/${options.maxIterations}`));

            // Run tests
            spinner.start('Running tests...');
            const testResult = await runTests(absolutePath, testFramework);
            result.finalTestResult = testResult;

            if (testResult.passed) {
                spinner.succeed(chalk.green(`All tests passed! (${testResult.passed_count}/${testResult.total})`));
                result.success = true;
                break;
            }

            spinner.info(`Tests: ${testResult.passed_count} passed, ${testResult.failed} failed`);

            // Process each failure
            for (const failure of testResult.failures) {
                console.log(chalk.yellow(`\n   ⚠ Fixing: ${failure.testName}`));

                // Read source file
                const sourceCode = readSourceFile(failure.file, absolutePath);
                if (!sourceCode) {
                    console.log(chalk.gray(`   Skipping: Could not read source file`));
                    continue;
                }

                // Generate fix
                spinner.start('AI generating fix...');
                const fix = await ai.generateFix(failure, sourceCode);

                if (!fix) {
                    spinner.warn('AI could not generate a fix');
                    continue;
                }

                spinner.succeed('Fix generated');

                if (options.dryRun) {
                    console.log(chalk.gray(`   [Dry run] Would apply fix to ${failure.file}`));
                    continue;
                }

                // Apply fix
                spinner.start('Applying fix...');
                try {
                    await applyAIFix(fix, failure.file, absolutePath);
                    result.fixesApplied++;
                    spinner.succeed('Fix applied');
                    logger.logPatchApplied(failure.file, fix.description);
                } catch (error) {
                    spinner.fail(`Failed to apply fix: ${error instanceof Error ? error.message : error}`);
                }
            }

            // Brief pause between iterations
            await sleep(500);
        }

        if (!result.success) {
            console.log(chalk.yellow(`\n⚠ Max iterations (${options.maxIterations}) reached`));
        }

    } catch (error) {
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
    console.log(chalk.gray(`   Fixes Applied: ${result.fixesApplied}`));
    console.log(result.success
        ? chalk.green(`   Status: ✓ All tests passing`)
        : chalk.yellow(`   Status: ⚠ Some tests still failing`)
    );

    // Feedback link
    console.log(chalk.cyan('\n💬 Feedback: https://fixgaurd.online/feedback\n'));

    return result;
}

/**
 * Read source file content
 */
function readSourceFile(filePath: string, basePath: string): string | null {
    const candidates = [
        filePath,
        path.join(basePath, filePath),
        path.join(basePath, 'src', filePath)
    ];

    for (const candidate of candidates) {
        if (fs.existsSync(candidate)) {
            return fs.readFileSync(candidate, 'utf-8');
        }
    }

    return null;
}

/**
 * Apply an AI-generated fix
 * AI returns full replacement code, not a diff
 */
async function applyAIFix(fix: Patch, testFile: string, basePath: string): Promise<void> {
    // The AI returns full code, find the actual source file
    let targetFile = fix.file;

    // Convert test file path to source file path
    if (testFile.includes('test_') || testFile.includes('.test.')) {
        const srcFile = testFile
            .replace('__tests__/', 'src/')
            .replace('tests/', 'src/')
            .replace('test_', '')
            .replace('.test.ts', '.ts')
            .replace('.test.js', '.js')
            .replace('_test.py', '.py');

        if (fs.existsSync(path.resolve(basePath, srcFile))) {
            targetFile = srcFile;
        }
    }

    const fullPath = path.resolve(basePath, targetFile);

    if (!fs.existsSync(fullPath)) {
        throw new Error(`Source file not found: ${fullPath}`);
    }

    // Backup and replace
    const backup = `${fullPath}.heal-backup`;
    fs.copyFileSync(fullPath, backup);

    try {
        fs.writeFileSync(fullPath, fix.diff);

        // Remove backup on success
        if (fs.existsSync(backup)) {
            fs.unlinkSync(backup);
        }
    } catch (error) {
        // Restore from backup on failure
        if (fs.existsSync(backup)) {
            fs.copyFileSync(backup, fullPath);
            fs.unlinkSync(backup);
        }
        throw error;
    }
}

function sleep(ms: number): Promise<void> {
    return new Promise(resolve => setTimeout(resolve, ms));
}
