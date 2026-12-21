#!/usr/bin/env node
/**
 * FixGuard CLI - Verifiable, local-first code evolution
 *
 * Commands:
 *   scan <path>           Analyze codebase (default: observe mode)
 *   report <path>         Generate a report from the latest (or given) run
 *   rollback <run-id>     Restore files changed by a run ("latest" works too)
 *   apply [run-id]        Apply proposals from a guided-refactor run
 *   heal <path>           AI-powered test-fix loop
 *   history [path]        List previous runs
 *   doctor [path]         Check installed tools
 *   init [path]           Create a configuration file
 *   rules                 List the rules FixGuard can fix automatically
 */

import * as fs from 'fs';
import * as path from 'path';
import { Command, Option } from 'commander';
import chalk from 'chalk';
import { ExecutionMode, parseMode } from './modes';
import { runScan } from '../core/scanner';
import { runHealLoop } from '../core/heal';
import { applyProposals } from '../core/apply';
import { generateReport, parseReportFormat, REPORT_FORMATS } from '../reporting/reporter';
import { rollback } from '../snapshots/rollback';
import { listRuns } from '../core/run-store';
import { listSnapshots } from '../snapshots/snapshot';
import { logger } from '../logging/logger';
import { CONFIG_FILENAMES, defaultConfigFileContents, findConfigFile, loadConfig } from '../config/config';
import { parseSeverity } from '../core/severity';
import { parseProvider } from '../ai/ai-provider';
import { getPythonBridge } from '../bridge/bridge';
import { runDoctor } from './doctor';
import { VERSION } from '../version';

function fail(error: unknown, action: string): never {
    logger.error(`${action} failed`, { error: error instanceof Error ? error.message : String(error) });
    console.error(chalk.red('Error:'), error instanceof Error ? error.message : error);
    process.exit(2);
}

export function buildProgram(): Command {
    const program = new Command();

    program
        .name('fixguard')
        .description('A verifiable, local-first system for safe code evolution')
        .version(VERSION);

    // Scan command
    program
        .command('scan <path>')
        .description('Analyze and optionally fix code issues')
        .option('--auto-fix', 'Enable safe-fix mode (low-risk auto-fixes only)')
        .option('--mode <mode>', 'Execution mode: observe, safe-fix, guided-refactor, ci', 'observe')
        .option('--ci', 'CI mode: strict, non-interactive, no auto-fix')
        .option('--config <path>', 'Path to configuration file')
        .addOption(new Option('--format <format>', 'Also write a report').choices([...REPORT_FORMATS, 'md']))
        .option('--output <file>', 'Report file (default: stdout when --format is given)')
        .option('--fail-on <severity>', 'Exit 1 when a finding reaches this severity (info|warning|error|critical|none)')
        .option('-y, --yes', 'guided-refactor: apply every approved proposal without asking')
        .option('--no-tests', 'Do not run the test suite when verifying fixes')
        .option('--python <path>', 'Python interpreter for the analysis layer')
        .option('-v, --verbose', 'Show every finding and recommendations')
        .option('-q, --quiet', 'Only print a one-line summary')
        .action(async (targetPath: string, options) => {
            try {
                let mode: ExecutionMode = ExecutionMode.OBSERVE;
                if (options.ci) {
                    mode = ExecutionMode.CI;
                } else if (options.autoFix) {
                    mode = ExecutionMode.SAFE_FIX;
                } else if (options.mode) {
                    mode = parseMode(options.mode);
                }

                const format = options.format ? parseReportFormat(options.format) : undefined;
                const reportToStdout = !!format && (!options.output || options.output === '-');
                if (!options.quiet && !reportToStdout) {
                    console.log(chalk.blue.bold('\n🔍 FixGuard') + chalk.gray(` v${VERSION}`));
                    console.log(chalk.gray(`   Mode: ${mode}`));
                    console.log(chalk.gray(`   Path: ${targetPath}\n`));
                }

                const result = await runScan(targetPath, mode, {
                    configPath: options.config,
                    quiet: options.quiet,
                    verbose: options.verbose,
                    format,
                    output: options.output,
                    failOn: options.failOn ? parseSeverity(options.failOn) : undefined,
                    yes: options.yes,
                    python: options.python,
                    noTests: options.tests === false
                });

                process.exit(result.exitCode);
            } catch (error) {
                fail(error, 'Scan');
            }
        });

    // Report command
    program
        .command('report [path]')
        .description('Generate a report from the latest scan (or --run-id)')
        .addOption(new Option('--format <format>', 'Output format').choices([...REPORT_FORMATS, 'md']).default('markdown'))
        .option('--output <path>', 'Output file path')
        .option('--run-id <id>', 'Generate report for a specific run')
        .action(async (targetPath: string | undefined, options) => {
            try {
                const written = await generateReport(targetPath || '.', {
                    format: options.format,
                    outputPath: options.output,
                    runId: options.runId
                });
                console.log(chalk.green(`✓ Report written to ${path.relative(process.cwd(), written) || written}`));
            } catch (error) {
                fail(error, 'Report generation');
            }
        });

    // Rollback command
    program
        .command('rollback <run-id>')
        .description('Restore every file a run changed ("latest" = most recent run with changes)')
        .option('--dry-run', 'Show what would be rolled back without applying')
        .option('--path <dir>', 'Directory that was scanned (default: current directory)')
        .option('--force', 'Restore even files that were edited after the run')
        .action(async (runId: string, options) => {
            try {
                console.log(chalk.blue.bold('\n⏪ FixGuard Rollback\n'));
                const result = await rollback(runId, { dryRun: options.dryRun, path: options.path, force: options.force });

                if (!result.success) {
                    console.log(chalk.red('✗ Rollback failed'));
                    console.log(chalk.gray(`  Reason: ${result.reason}`));
                    process.exit(1);
                }
                console.log(chalk.gray(`   Run ID: ${result.runId}`));
                if (options.dryRun) {
                    console.log(chalk.yellow(`   Dry run: would restore ${result.filesRestored} file(s)`));
                    for (const file of result.files) console.log(chalk.gray(`     - ${file}`));
                    if (result.reason) console.log(chalk.yellow(`   ${result.reason}`));
                } else if (result.filesRestored === 0) {
                    console.log(chalk.gray('   This run did not change any files - nothing to restore.'));
                } else {
                    console.log(chalk.green(`✓ Restored ${result.filesRestored} file(s) to their pre-run state`));
                    for (const file of result.files) console.log(chalk.gray(`     - ${file}`));
                }
            } catch (error) {
                fail(error, 'Rollback');
            }
        });

    // Apply command
    program
        .command('apply [run-id]')
        .description('Apply the proposals from a guided-refactor scan (latest by default)')
        .option('--path <dir>', 'Directory that was scanned (default: current directory)')
        .option('-y, --yes', 'Apply every proposal without asking')
        .option('--dry-run', 'Only show the proposals')
        .option('--python <path>', 'Python interpreter for the analysis layer')
        .action(async (runId: string | undefined, options) => {
            try {
                await applyProposals(runId, { path: options.path, yes: options.yes, dryRun: options.dryRun, python: options.python });
            } catch (error) {
                fail(error, 'Apply');
            }
        });

    // Heal command - AI-powered test-fix loop
    program
        .command('heal <path>')
        .description('AI-powered test-fix loop (default provider: local Ollama)')
        .option('--max-iterations <n>', 'Maximum fix attempts', '5')
        .option('--ai-provider <provider>', 'AI provider: ollama, openai, anthropic, groq')
        .option('--model <model>', 'AI model name (default depends on provider)')
        .option('--base-url <url>', 'Custom endpoint (Ollama host or OpenAI-compatible URL)')
        .option('--dry-run', 'Show what would be fixed without applying')
        .option('--keep-changes', 'Keep AI changes even if the tests get worse')
        .action(async (targetPath: string, options) => {
            try {
                const { config } = loadConfig(path.resolve(targetPath));
                const provider = parseProvider(options.aiProvider || config.ai.provider || 'ollama');
                const maxIterations = parseInt(options.maxIterations, 10);
                if (!Number.isFinite(maxIterations) || maxIterations < 1) {
                    throw new Error('--max-iterations must be a positive number');
                }
                const result = await runHealLoop(targetPath, {
                    maxIterations,
                    aiProvider: {
                        provider,
                        model: options.model || (provider === (config.ai.provider || 'ollama') ? config.ai.model || '' : ''),
                        baseUrl: options.baseUrl || config.ai.baseUrl
                    },
                    dryRun: options.dryRun || false,
                    keepChanges: options.keepChanges || false,
                    generateTests: false
                });

                process.exit(result.success ? 0 : 1);
            } catch (error) {
                fail(error, 'Heal');
            }
        });

    // History command
    program
        .command('history [path]')
        .alias('list')
        .description('List previous runs and rollback points')
        .option('-n, --limit <n>', 'How many runs to show', '15')
        .action((targetPath: string | undefined, options) => {
            const baseDir = path.resolve(targetPath || '.');
            const runs = listRuns(baseDir);
            const snapshots = new Map(listSnapshots(baseDir).map(s => [s.runId, s]));
            const limit = parseInt(options.limit, 10) || 15;
            if (runs.length === 0 && snapshots.size === 0) {
                console.log(chalk.gray(`No FixGuard runs found in ${baseDir}`));
                return;
            }
            console.log(chalk.blue.bold('\n🕘 FixGuard history\n'));
            console.log(chalk.gray('  RUN ID    DATE                 COMMAND            FINDINGS  CHANGED  STATUS'));
            const seen = new Set<string>();
            const rows: Array<{ id: string; date: string; command: string; findings: string; changed: number; status: string }> = [];
            for (const run of runs) {
                const snap = snapshots.get(run.runId);
                seen.add(run.runId);
                rows.push({
                    id: run.runId, date: run.startedAt, command: `scan ${run.mode}`, findings: String(run.findings.length),
                    changed: snap?.files.length || 0,
                    status: snap?.rolledBackAt || run.rolledBack ? 'rolled back' : run.exitCode === 0 ? 'ok' : `exit ${run.exitCode}`
                });
            }
            for (const snap of snapshots.values()) {
                if (seen.has(snap.runId)) continue;
                rows.push({
                    id: snap.runId, date: snap.createdAt, command: snap.command || '-', findings: '-',
                    changed: snap.files.length, status: snap.rolledBackAt ? 'rolled back' : '-'
                });
            }
            rows.sort((a, b) => b.date.localeCompare(a.date));
            for (const row of rows.slice(0, limit)) {
                const date = new Date(row.date).toISOString().replace('T', ' ').slice(0, 19);
                console.log(`  ${chalk.cyan(row.id.slice(0, 8))}  ${date}  ${row.command.slice(0, 17).padEnd(17)}  ${row.findings.padStart(8)}  ` +
                    `${String(row.changed).padStart(7)}  ${row.status === 'ok' ? chalk.green(row.status) : chalk.yellow(row.status)}`);
            }
            console.log(chalk.gray('\n  fixguard report --run-id <id> · fixguard rollback <id>\n'));
        });

    // Doctor command
    program
        .command('doctor [path]')
        .description('Check which analysis tools and AI providers are available')
        .action(async (targetPath: string | undefined) => {
            const ready = await runDoctor(targetPath || '.');
            process.exit(ready ? 0 : 1);
        });

    // Init command
    program
        .command('init [path]')
        .description(`Create a ${CONFIG_FILENAMES[0]} configuration file`)
        .option('--force', 'Overwrite an existing configuration file')
        .action((targetPath: string | undefined, options) => {
            const baseDir = path.resolve(targetPath || '.');
            const existing = findConfigFile(baseDir);
            if (existing && !options.force) {
                console.log(chalk.yellow(`Config already exists: ${existing} (use --force to overwrite)`));
                return;
            }
            const file = existing || path.join(baseDir, CONFIG_FILENAMES[0]);
            fs.writeFileSync(file, defaultConfigFileContents());
            console.log(chalk.green(`✓ Created ${path.relative(process.cwd(), file) || file}`));

            const gitignore = path.join(baseDir, '.gitignore');
            const ignoreText = fs.existsSync(gitignore) ? fs.readFileSync(gitignore, 'utf-8') : '';
            if (!/^\.fixguard\/?$/m.test(ignoreText)) {
                fs.writeFileSync(gitignore, ignoreText + (ignoreText && !ignoreText.endsWith('\n') ? '\n' : '') + '\n# FixGuard runtime files\n.fixguard/\n');
                console.log(chalk.green('✓ Added .fixguard/ to .gitignore'));
            }
        });

    // Rules command
    program
        .command('rules')
        .description('List the rules FixGuard can fix')
        .option('--python <path>', 'Python interpreter for the analysis layer')
        .action(async (options) => {
            const result = await getPythonBridge(options.python).availableFixers();
            if (!result.success || !result.data) fail(new Error(result.error), 'Listing rules');
            console.log(chalk.blue.bold('\n🔧 Fixable rules\n'));
            console.log(chalk.gray('  RULE                                CONFIDENCE  APPLIED BY            DESCRIPTION'));
            for (const rule of result.data) {
                const how = rule.description.includes('manual') ? 'report only'
                    : rule.auto_fixable ? '--auto-fix' : 'guided-refactor';
                console.log(`  ${rule.rule.padEnd(36)}${rule.confidence.toFixed(2).padStart(10)}  ${how.padEnd(20)}  ${chalk.gray(rule.description)}`);
            }
            console.log('');
        });

    return program;
}

if (require.main === module) {
    buildProgram().parseAsync(process.argv).catch(error => fail(error, 'Command'));
}
