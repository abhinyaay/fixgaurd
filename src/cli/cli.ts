#!/usr/bin/env node
/**
 * FixGuard CLI - Verifiable, local-first code evolution
 * 
 * Commands:
 *   scan .              Analyze codebase (default: observe mode)
 *   scan . --auto-fix   Apply low-risk fixes automatically
 *   scan . --mode=X     Use specific mode (observe|safe-fix|guided-refactor|ci)
 *   report .            Generate reports
 *   rollback <run-id>   Rollback to pre-run state
 */

import { Command } from 'commander';
import chalk from 'chalk';
import { ExecutionMode, parseMode } from './modes';
import { runScan } from '../core/scanner';
import { runHealLoop } from '../core/heal';
import { generateReport } from '../reporting/reporter';
import { rollback } from '../snapshots/rollback';
import { logger } from '../logging/logger';

const program = new Command();

program
    .name('fixguard')
    .description('A verifiable, local-first system for safe code evolution')
    .version('0.1.0');

// Scan command
program
    .command('scan <path>')
    .description('Analyze and optionally fix code issues')
    .option('--auto-fix', 'Enable safe-fix mode (low-risk auto-fixes only)')
    .option('--mode <mode>', 'Execution mode: observe, safe-fix, guided-refactor, ci', 'observe')
    .option('--ci', 'CI mode: strict, non-interactive, no auto-fix')
    .option('--config <path>', 'Path to configuration file')
    .option('-v, --verbose', 'Show detailed output')
    .option('-q, --quiet', 'Suppress non-essential output')
    .action(async (path: string, options) => {
        try {
            // Determine execution mode
            let mode: ExecutionMode = ExecutionMode.OBSERVE;

            if (options.ci) {
                mode = ExecutionMode.CI;
            } else if (options.autoFix) {
                mode = ExecutionMode.SAFE_FIX;
            } else if (options.mode) {
                mode = parseMode(options.mode);
            }

            console.log(chalk.blue.bold('\n🔍 FixGuard'));
            console.log(chalk.gray(`   Mode: ${mode}`));
            console.log(chalk.gray(`   Path: ${path}\n`));

            const result = await runScan(path, mode, options.config);

            // Exit with appropriate code
            process.exit(result.exitCode);
        } catch (error) {
            logger.error('Scan failed', { error });
            console.error(chalk.red('Error:'), error instanceof Error ? error.message : error);
            process.exit(1);
        }
    });

// Report command
program
    .command('report <path>')
    .description('Generate analysis reports')
    .option('--format <format>', 'Output format: markdown, json, sarif', 'markdown')
    .option('--output <path>', 'Output file path')
    .option('--run-id <id>', 'Generate report for specific run')
    .action(async (path: string, options) => {
        try {
            console.log(chalk.blue.bold('\n📊 FixGuard Report Generator\n'));

            await generateReport(path, {
                format: options.format,
                outputPath: options.output,
                runId: options.runId
            });

            console.log(chalk.green('✓ Report generated successfully'));
        } catch (error) {
            logger.error('Report generation failed', { error });
            console.error(chalk.red('Error:'), error instanceof Error ? error.message : error);
            process.exit(1);
        }
    });

// Rollback command
program
    .command('rollback <run-id>')
    .description('Rollback changes from a specific run')
    .option('--dry-run', 'Show what would be rolled back without applying')
    .action(async (runId: string, options) => {
        try {
            console.log(chalk.blue.bold('\n⏪ FixGuard Rollback\n'));
            console.log(chalk.gray(`   Run ID: ${runId}`));

            if (options.dryRun) {
                console.log(chalk.yellow('   (Dry run - no changes will be made)\n'));
            }

            const result = await rollback(runId, { dryRun: options.dryRun });

            if (result.success) {
                console.log(chalk.green(`✓ Successfully rolled back to pre-run state`));
                console.log(chalk.gray(`  Files restored: ${result.filesRestored}`));
            } else {
                console.log(chalk.red('✗ Rollback failed'));
                console.log(chalk.gray(`  Reason: ${result.reason}`));
                process.exit(1);
            }
        } catch (error) {
            logger.error('Rollback failed', { error });
            console.error(chalk.red('Error:'), error instanceof Error ? error.message : error);
            process.exit(1);
        }
    });

// Heal command - AI-powered test-fix loop
program
    .command('heal <path>')
    .description('AI-powered test generation and fix loop')
    .option('--max-iterations <n>', 'Maximum fix attempts', '5')
    .option('--ai-provider <provider>', 'AI provider: ollama, openai, anthropic, groq', 'ollama')
    .option('--model <model>', 'AI model name', 'codellama')
    .option('--dry-run', 'Show what would be fixed without applying')
    .action(async (targetPath: string, options) => {
        try {
            const result = await runHealLoop(targetPath, {
                maxIterations: parseInt(options.maxIterations, 10) || 5,
                aiProvider: {
                    provider: options.aiProvider as 'ollama' | 'openai' | 'anthropic' | 'groq',
                    model: options.model,
                    apiKey: process.env[`${options.aiProvider.toUpperCase()}_API_KEY`]
                },
                dryRun: options.dryRun || false,
                generateTests: false
            });

            process.exit(result.success ? 0 : 1);
        } catch (error) {
            logger.error('Heal failed', { error });
            console.error(chalk.red('Error:'), error instanceof Error ? error.message : error);
            process.exit(1);
        }
    });

program.parse();
