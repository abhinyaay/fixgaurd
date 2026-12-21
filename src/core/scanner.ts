/**
 * Core Scanner - Main orchestration for FixGuard workflow
 *
 *  1. Load configuration, create snapshot
 *  2. Detect environment deterministically
 *  3. Static analysis (ESLint / Ruff, or built-in rules when missing)
 *  4. Security scanning (npm audit / Bandit / built-in rules, secrets)
 *  5. Security hardening review (OWASP heuristics)
 *  6. Filter: config ignores, disabled rules, inline suppressions
 *  7. Generate fixes bottom-up per file, judged by the decision engine
 *  8. Apply (safe-fix) or propose / ask (guided-refactor)
 *  9. Verify: re-analyse + run tests; roll back automatically on regression
 * 10. Persist run record, write reports, compute exit code
 */

import * as fs from 'fs';
import * as path from 'path';
import chalk from 'chalk';
import ora, { Ora } from 'ora';
import { ExecutionMode, getCapabilities } from '../cli/modes';
import { detectEnvironment, Environment } from '../detection/detector';
import { applyPatches, baseDirFor, createSnapshot, revertToSnapshot, StalePatchError } from '../snapshots/snapshot';
import { DecisionEngine } from '../decision/decision';
import { Finding, Patch, PythonBridge, ToolStatus, getPythonBridge } from '../bridge/bridge';
import { logger } from '../logging/logger';
import { CustomRule, FixGuardConfig, loadConfig } from '../config/config';
import { runCustomRules } from './custom-rules';
import { Severity, meetsThreshold } from './severity';
import {
    countBySeverity,
    dedupeFindings,
    dropSemgrepOverlaps,
    filterFindings,
    isSecurityFinding,
    normalizePaths,
    relativeTo,
    sortFindings
} from './findings';
import { RejectedPatch, RunRecord, saveRun } from './run-store';
import { TestResult, detectTestFrameworks, runTestSuites } from '../testing/test-runner';
import { ReportFormat, renderReport, reportExtension } from '../reporting/reporter';
import { askPatch, colorizeDiff, isInteractive } from '../cli/prompt';
import { changedFiles } from './git';
import { BASELINE_FILENAME, applyBaseline, readBaseline } from './baseline';
import { VERSION } from '../version';

export interface ScanResult {
    exitCode: number;
    runId: string;
    environment: Environment;
    findings: Finding[];
    patchesApplied: Patch[];
    patchesProposed: Patch[];
    patchesRejected: Patch[];
    securityHardening: {
        checked: string[];
        applied: string[];
        proposed: string[];
    };
    testsRun: number;
    testsPassed: number;
    rolledBack: boolean;
    reportPath?: string;
    warnings: string[];
}

export interface ScanOptions {
    configPath?: string;
    quiet?: boolean;
    verbose?: boolean;
    /** Write a report in this format */
    format?: ReportFormat;
    /** Report destination; "-" or omitted with format = stdout */
    output?: string;
    /** Exit non-zero when a finding reaches this severity */
    failOn?: Severity | 'none';
    /** guided-refactor: apply every approved proposal without asking */
    yes?: boolean;
    /** Override the Python interpreter */
    python?: string;
    /** Skip running the project's test suite during verification */
    noTests?: boolean;
    /** Only report findings in files changed since this git ref (true = HEAD, i.e. uncommitted work) */
    changed?: string | boolean;
    /** With `changed`: only files staged for commit */
    staged?: boolean;
    /**
     * Baseline of known findings to hide (observe / CI modes). Default: use
     * .fixguard-baseline.json when it exists; false = never.
     */
    baseline?: string | false;
    /** Print nothing at all (used by `fixguard baseline`) */
    silent?: boolean;
}

const MAX_FINDINGS_SHOWN = 40;

/** Optional tools that cover the whole project rather than one language */
export interface ExtraTools {
    /** Run Semgrep with these rule sets ([] = project's own or p/default); undefined = don't run */
    semgrepConfigs?: string[];
    /** Hide Semgrep rules labelled below this confidence */
    semgrepMinConfidence?: string;
    /** Run OSV-Scanner instead of npm audit / pip-audit */
    osv?: boolean;
}

/** Decide which optional tools run, from the config and what is installed. */
export function resolveExtraTools(config: Pick<FixGuardConfig, 'semgrep' | 'osvScanner'>, tools: ToolStatus): { extras: ExtraTools; warnings: string[] } {
    const warnings: string[] = [];
    const extras: ExtraTools = {};
    if (config.semgrep.enabled !== false) {
        if (tools.semgrep) {
            extras.semgrepConfigs = config.semgrep.config;
            extras.semgrepMinConfidence = config.semgrep.minConfidence;
        }
        else if (config.semgrep.enabled === true) warnings.push('Semgrep is enabled in the config but not installed (pip install semgrep)');
    }
    if (config.osvScanner.enabled !== false) {
        if (tools.osv_scanner) extras.osv = true;
        else if (config.osvScanner.enabled === true) {
            warnings.push('OSV-Scanner is enabled in the config but not installed (https://google.github.io/osv-scanner/installation/)');
        }
    }
    return { extras, warnings };
}

interface AnalysisOutput {
    findings: Finding[];
    warnings: string[];
    toolsUsed: string[];
}

/**
 * Run every analyzer once per language family and return raw findings
 * (absolute paths, not yet filtered).
 */
export async function analyzeTarget(
    bridge: PythonBridge,
    targetPath: string,
    languages: string[],
    ignore: string[],
    custom?: { baseDir: string; rules: CustomRule[] },
    extras: ExtraTools = {}
): Promise<AnalysisOutput> {
    const findings: Finding[] = [];
    const warnings: string[] = [];
    const toolsUsed = new Set<string>();

    const families = new Set<string>();
    for (const lang of languages) {
        if (lang === 'javascript' || lang === 'typescript') families.add('javascript');
        else if (lang === 'python' || lang === 'go' || lang === 'shell') families.add(lang);
    }
    const unsupported = languages.filter(l => !['javascript', 'typescript', 'python', 'go', 'shell'].includes(l));
    // Semgrep's rule sets cover Java, Ruby, PHP, C#, Rust, Kotlin and more
    if (unsupported.length && !extras.semgrepConfigs) {
        warnings.push(`No linters for ${unsupported.join(', ')} yet - only secret detection runs for those files`);
    }

    const collect = (label: string, result: { success: boolean; data?: Finding[] | null; error?: string }) => {
        if (result.success && result.data) {
            for (const f of result.data) {
                findings.push(f);
                if (f.tool) toolsUsed.add(f.tool);
            }
        } else if (!result.success) {
            warnings.push(`${label} failed: ${String(result.error).replace(/^RuntimeError: /, '')}`);
        }
    };

    for (const family of families) {
        collect(`Static analysis (${family})`, await bridge.analyze({ file: targetPath, language: family, analyzerType: 'static', ignore }));
        collect(`Security scan (${family})`, await bridge.analyze({
            file: targetPath, language: family, analyzerType: 'security', ignore,
            options: { skipDependencyAudit: !!extras.osv }
        }));
    }
    if (extras.semgrepConfigs) {
        const semgrep = await bridge.analyze({
            file: targetPath, language: 'any', analyzerType: 'semgrep', ignore, options: { semgrepConfigs: extras.semgrepConfigs, semgrepMinConfidence: extras.semgrepMinConfidence }
        });
        collect('Semgrep', semgrep);
        if (semgrep.success) toolsUsed.add('semgrep');
    }
    if (extras.osv) {
        const osv = await bridge.analyze({ file: targetPath, language: 'any', analyzerType: 'dependencies', ignore });
        collect('OSV-Scanner', osv);
        if (osv.success) toolsUsed.add('osv-scanner');
    }
    collect('Secret detection', await bridge.analyze({ file: targetPath, language: 'any', analyzerType: 'secrets', ignore }));
    collect('Dockerfile / compose checks', await bridge.analyze({ file: targetPath, language: 'any', analyzerType: 'infra', ignore }));

    if (custom && custom.rules.length) {
        try {
            const customFindings = runCustomRules(targetPath, custom.baseDir, custom.rules, ignore);
            findings.push(...customFindings);
            if (customFindings.length) toolsUsed.add('fixguard-custom');
        } catch (error) {
            warnings.push(`Custom rules failed: ${error instanceof Error ? error.message : error}`);
        }
    }

    const hardening = await bridge.analyzeSecurityHardening(targetPath, ignore);
    collect('Security hardening', {
        ...hardening,
        data: hardening.data?.map(f => ({ ...f, tool: f.tool || 'fixguard-hardening' }))
    });

    return {
        findings: dropSemgrepOverlaps(normalizePaths(findings, targetPath)),
        warnings: Array.from(new Set(warnings)),
        toolsUsed: Array.from(toolsUsed).sort()
    };
}

export async function runScan(
    targetPath: string,
    mode: ExecutionMode,
    optionsOrConfigPath: ScanOptions | string = {}
): Promise<ScanResult> {
    const options: ScanOptions = typeof optionsOrConfigPath === 'string'
        ? { configPath: optionsOrConfigPath }
        : optionsOrConfigPath;

    const startedAt = new Date();
    const absoluteTarget = path.resolve(targetPath);
    if (!fs.existsSync(absoluteTarget)) {
        throw new Error(`Path does not exist: ${absoluteTarget}`);
    }
    const baseDir = baseDirFor(absoluteTarget);
    const { config, source: configSource } = loadConfig(baseDir, options.configPath);
    const python = options.python || config.python;
    const capabilities = getCapabilities(mode);
    const bridge = getPythonBridge(python);
    const decision = new DecisionEngine(mode);
    const failOn: Severity | 'none' = options.failOn ?? (mode === ExecutionMode.CI ? config.failOn : 'none');
    const runTestsEnabled = config.runTests && !options.noTests;

    const reportToStdout = !!options.format && (!options.output || options.output === '-');
    const quiet = !!options.quiet || !!options.silent || reportToStdout;
    const say = (message = '') => { if (!quiet) process.stdout.write(message + '\n'); };

    const runId = logger.startRun(baseDir);
    const result: ScanResult = {
        exitCode: 0,
        runId,
        environment: { languages: [], frameworks: [], buildSystems: [], testFrameworks: [], packageManagers: [], runtimes: [], apiLayers: [] },
        findings: [],
        patchesApplied: [],
        patchesProposed: [],
        patchesRejected: [],
        securityHardening: { checked: [], applied: [], proposed: [] },
        testsRun: 0,
        testsPassed: 0,
        rolledBack: false,
        warnings: []
    };
    const rejected: RejectedPatch[] = [];
    let tools: ToolStatus | undefined;
    let toolsUsed: string[] = [];
    let suppressedCount = 0;
    let baselinedCount = 0;
    let changedScope: RunRecord['changedScope'];
    let verification: RunRecord['verification'];
    let baselineTests: TestResult | undefined;
    const testFrameworks = detectTestFrameworks(baseDir);
    const testFramework = testFrameworks.length ? testFrameworks.join('+') : 'unknown';

    const spinner: Ora = ora({ isSilent: quiet, stream: process.stderr });

    try {
        if (configSource) say(chalk.gray(`   Config: ${path.relative(process.cwd(), configSource) || configSource}`));

        // Step 1: Snapshot
        spinner.start('Creating snapshot...');
        await createSnapshot(runId, absoluteTarget, `scan --mode=${mode}`);
        spinner.succeed('Snapshot created');
        logger.info('Snapshot created', { runId, targetPath: baseDir });

        // Step 2: Environment
        spinner.start('Detecting environment...');
        result.environment = await detectEnvironment(absoluteTarget);
        spinner.succeed(`Environment detected: ${result.environment.languages.join(', ') || 'no supported languages'}` +
            (result.environment.frameworks.length ? chalk.gray(` (${result.environment.frameworks.join(', ')})`) : ''));
        logger.logEnvironment(result.environment as unknown as Record<string, unknown>);

        // Step 3-5: Analysis
        spinner.start('Checking Python analysis layer...');
        const status = await bridge.toolStatus(absoluteTarget);
        if (!status.success || !status.data) {
            spinner.fail('Python analysis layer unavailable');
            throw new Error(`${status.error}\n   FixGuard needs Python 3.8+ for analysis. Set "python" in the config, ` +
                'FIXGUARD_PYTHON, or pass --python. Run `fixguard doctor` for details.');
        }
        tools = status.data;
        spinner.succeed(`Python ${tools.python} ready`);

        const families = result.environment.languages;
        if (families.some(l => l === 'javascript' || l === 'typescript') && !tools.eslint) {
            result.warnings.push('ESLint not installed in this project - using FixGuard built-in JS rules');
        }
        if (families.includes('python') && !tools.ruff) {
            result.warnings.push('Ruff not installed - using FixGuard built-in Python rules (pip install ruff for more)');
        }
        if (families.includes('python') && !tools.bandit) {
            result.warnings.push('Bandit not installed - using FixGuard built-in Python security rules (pip install bandit for more)');
        }
        if (families.includes('shell') && !tools.shellcheck) {
            result.warnings.push('ShellCheck not installed - using FixGuard built-in shell rules');
        }
        if (families.includes('go') && !tools.go) {
            result.warnings.push('Go not installed - skipping go vet, built-in Go security rules still run');
        }

        const { extras, warnings: toolWarnings } = resolveExtraTools(config, tools);
        result.warnings.push(...toolWarnings);

        spinner.start('Running static analysis, security scan and hardening review' +
            (extras.semgrepConfigs ? ', Semgrep' : '') + (extras.osv ? ', OSV-Scanner' : '') + '...');
        const analysis = await analyzeTarget(bridge, absoluteTarget, families, config.ignore, { baseDir, rules: config.customRules }, extras);
        result.warnings.push(...analysis.warnings);
        toolsUsed = analysis.toolsUsed;

        const filtered = filterFindings(dedupeFindings(analysis.findings), {
            baseDir,
            ignore: config.ignore,
            disabledRules: config.disabledRules
        });
        suppressedCount = filtered.suppressed;
        let kept = filtered.kept;

        if (options.changed || options.staged) {
            const ref = typeof options.changed === 'string' ? options.changed : undefined;
            const changed = new Set(changedFiles(baseDir, { ref, staged: options.staged }).map(realPath));
            kept = kept.filter(f => !!f.file && changed.has(realPath(f.file)));
            changedScope = { ref: options.staged ? 'staged' : ref || 'HEAD', files: changed.size };
        }

        const baselinePath = resolveBaselinePath(baseDir, options.baseline);
        if (baselinePath && !capabilities.canAutoFix && !capabilities.canRefactor) {
            const { fresh, known } = applyBaseline(kept, readBaseline(baselinePath), baseDir);
            kept = fresh;
            baselinedCount = known.length;
        }
        result.findings = sortFindings(kept);
        const securityFindings = result.findings.filter(isSecurityFinding);
        result.securityHardening.checked = Array.from(new Set(
            result.findings.filter(f => f.category === 'security-hardening').map(f => f.rule)
        ));
        spinner.succeed(`Analysis complete: ${result.findings.length} findings (${securityFindings.length} security)` +
            (changedScope ? chalk.gray(` - limited to ${changedScope.files} changed file(s)`) : '') +
            (baselinedCount ? chalk.gray(` - ${baselinedCount} known (baseline)`) : '') +
            (suppressedCount ? chalk.gray(` - ${suppressedCount} suppressed`) : ''));
        logger.logSecurityFindings(securityFindings);
        logger.info('Findings', { count: result.findings.length, findings: result.findings });

        for (const warning of result.warnings) say(chalk.yellow(`   ⚠ ${warning}`));
        printFindings(result.findings, baseDir, !!options.verbose, say);

        // Step 6-8: Fixes
        if (capabilities.canAutoFix || capabilities.canRefactor) {
            const interactive = capabilities.requiresApproval && !options.yes && isInteractive() && !quiet;
            let applyAll = !!options.yes;
            let stopAsking = false;
            if (!interactive) spinner.start('Generating fixes...');

            const byFile = new Map<string, Finding[]>();
            for (const finding of result.findings) {
                if (!isFixable(finding, mode) || !finding.file) continue;
                const list = byFile.get(finding.file) || [];
                list.push(finding);
                byFile.set(finding.file, list);
            }

            const ensureBaselineTests = async () => {
                if (baselineTests || !runTestsEnabled || testFramework === 'unknown') return;
                const wasSpinning = spinner.isSpinning;
                spinner.start('Running tests before applying fixes (baseline)...');
                baselineTests = await runTestSuites(baseDir, testFrameworks);
                const describe = (r: TestResult) => r.total === 0 && r.passed
                    ? 'succeeded but reported no test counts'
                    : `${r.passed_count} passed, ${r.failed} failed`;
                const suites = baselineTests.suites || [];
                spinner.info('Baseline tests: ' + (suites.length > 1
                    ? suites.map(s => `${s.framework} ${describe(s.result)}`).join('; ')
                    : describe(baselineTests)));
                if (wasSpinning) spinner.start('Generating fixes...');
            };

            for (const [file, fileFindings] of byFile) {
                // Bottom-up so each fix leaves the line numbers above it valid
                const ordered = [...fileFindings].sort((a, b) => b.line - a.line);
                // Once a line has been rewritten (or deleted) the other findings
                // reported for it no longer describe the file: leave them for the next run.
                const touchedLines = new Set<number>();
                for (const finding of ordered) {
                    if (touchedLines.has(finding.line)) continue;
                    const fixResult = await bridge.generateFix({
                        file,
                        finding,
                        mode: capabilities.canRefactor ? 'guided-refactor' : 'safe-fix'
                    });
                    if (!fixResult.success || !fixResult.data) continue;
                    const patch: Patch = fixResult.data;

                    const verdict = await decision.evaluate(patch, finding);
                    if (!verdict.approved) {
                        result.patchesRejected.push(patch);
                        rejected.push({ patch, reason: verdict.reason });
                        logger.info('Patch rejected', { file: patch.file, reason: verdict.reason });
                        continue;
                    }

                    let shouldApply = !capabilities.requiresApproval || applyAll;
                    if (capabilities.requiresApproval && !applyAll && interactive && !stopAsking) {
                        say('');
                        say(chalk.yellow(`📝 ${relativeTo(baseDir, patch.file)}: ${patch.description}`) +
                            chalk.gray(` [${finding.rule}, confidence ${patch.confidence}]`));
                        say(colorizeDiff(patch.diff));
                        const answer = await askPatch();
                        if (answer === 'yes') shouldApply = true;
                        if (answer === 'all') { shouldApply = true; applyAll = true; }
                        if (answer === 'quit') stopAsking = true;
                    }

                    if (!shouldApply) {
                        result.patchesProposed.push(patch);
                        if (!interactive) say(chalk.yellow(`\n📝 Proposed: ${relativeTo(baseDir, patch.file)}: ${patch.description}`));
                        continue;
                    }

                    try {
                        await ensureBaselineTests();
                        await applyPatches([patch], runId);
                        touchedLines.add(finding.line);
                        result.patchesApplied.push(patch);
                        if (isSecurityFinding(finding)) result.securityHardening.applied.push(finding.rule);
                        if (!interactive) spinner.clear();
                        say(chalk.green(`✓ Applied: ${relativeTo(baseDir, patch.file)}: ${patch.description}`));
                    } catch (error) {
                        const reason = error instanceof StalePatchError
                            ? 'File changed while fixing; skipped'
                            : `Could not apply: ${error instanceof Error ? error.message : error}`;
                        result.patchesRejected.push(patch);
                        rejected.push({ patch, reason });
                    }
                }
            }
            result.securityHardening.proposed = Array.from(new Set(
                result.patchesProposed.filter(p => p.rule && ['secret-detection', 'insecure-secret-handling'].includes(p.rule)).map(p => p.rule as string)
            ));

            if (!interactive) {
                spinner.succeed(`Fixes: ${result.patchesApplied.length} applied, ${result.patchesProposed.length} proposed, ` +
                    `${result.patchesRejected.length} rejected`);
            }
        }

        // Step 9: Verify applied changes
        if (result.patchesApplied.length > 0) {
            spinner.start('Verifying changes (re-analysis' + (runTestsEnabled && testFramework !== 'unknown' ? ' + tests' : '') + ')...');
            const baselineFindings = result.findings;
            const check = await decision.verifyAll(baseDir, {
                analyze: async () => {
                    const again = await analyzeTarget(bridge, absoluteTarget, result.environment.languages, config.ignore,
                        { baseDir, rules: config.customRules }, extras);
                    return filterFindings(dedupeFindings(again.findings), {
                        baseDir, ignore: config.ignore, disabledRules: config.disabledRules
                    }).kept;
                },
                baseline: baselineFindings,
                runTests: runTestsEnabled,
                baselineTests
            });
            verification = { passed: check.passed, checks: check.checks };
            result.testsRun = check.testsRun;
            result.testsPassed = check.testsPassed;

            if (!check.passed) {
                spinner.fail('Verification failed - rolling back every change from this run');
                for (const c of check.checks.filter(c => !c.passed)) say(chalk.red(`   ✗ ${c.name}: ${c.details}`));
                await revertToSnapshot(runId, baseDir, { force: true });
                logger.logRollback(runId, true);
                result.rolledBack = true;
                result.exitCode = 1;
            } else {
                spinner.succeed('Verification passed' + (check.testsSkippedReason ? chalk.gray(` (tests skipped: ${check.testsSkippedReason})`) : ''));
            }
        }

        // Exit code from severity threshold
        const blocking = result.findings.filter(f => meetsThreshold(f.severity, failOn));
        if (blocking.length > 0) {
            result.exitCode = 1;
            say(chalk.red(`\n✗ ${blocking.length} finding(s) at or above "${failOn}" severity`));
        }
    } catch (error) {
        spinner.stop();
        const message = error instanceof Error ? error.message : String(error);
        logger.error('Scan failed', { error: message });
        result.exitCode = 2;
        result.warnings.push(`Scan failed: ${message}`);
        process.stderr.write(chalk.red(`\n✗ ${message}\n`));

        if (result.patchesApplied.length > 0 && !result.rolledBack) {
            try {
                await revertToSnapshot(runId, baseDir, { force: true });
                logger.logRollback(runId, true);
                result.rolledBack = true;
                process.stderr.write(chalk.yellow('   Changes from this run were rolled back.\n'));
            } catch {
                logger.error('Rollback failed', { runId });
            }
        }
    } finally {
        logger.endRun();
    }

    // Step 10: Persist + report
    const record: RunRecord = {
        runId,
        version: VERSION,
        startedAt: startedAt.toISOString(),
        finishedAt: new Date().toISOString(),
        durationMs: Date.now() - startedAt.getTime(),
        mode,
        targetPath: absoluteTarget,
        baseDir,
        environment: result.environment,
        tools,
        toolsUsed,
        warnings: result.warnings,
        findings: result.findings.map(f => ({ ...f, file: relativeTo(baseDir, f.file) })),
        suppressedCount,
        baselinedCount,
        changedScope,
        patchesApplied: result.patchesApplied.map(p => relativePatch(p, baseDir, false)),
        patchesProposed: result.patchesProposed.map(p => relativePatch(p, baseDir, false)),
        patchesRejected: rejected.map(r => ({ patch: relativePatch(r.patch, baseDir, false), reason: r.reason })),
        securityHardening: result.securityHardening,
        tests: {
            framework: testFramework,
            run: result.testsRun,
            passed: result.testsPassed,
            baselineFailed: baselineTests?.failed
        },
        verification,
        rolledBack: result.rolledBack,
        failOn,
        exitCode: result.exitCode,
        aiInvolvement: false
    };
    try {
        saveRun(record);
    } catch (error) {
        logger.warn('Could not save run record', { error: String(error) });
    }

    if (options.format) {
        const report = renderReport(record, options.format);
        if (reportToStdout) {
            process.stdout.write(report + '\n');
        } else {
            fs.mkdirSync(path.dirname(path.resolve(options.output as string)), { recursive: true });
            fs.writeFileSync(options.output as string, report);
            result.reportPath = path.resolve(options.output as string);
        }
    }

    if (!quiet) {
        printSummary(record, result, say);
    } else if (options.quiet && !options.silent && !reportToStdout && result.exitCode !== 2) {
        const counts = countBySeverity(result.findings);
        process.stdout.write(`${result.findings.length} findings (critical ${counts.critical}, error ${counts.error}, ` +
            `warning ${counts.warning}, info ${counts.info}) - run ${runId}\n`);
        // Say what failed the run, so a blocked commit or CI job is actionable
        const blocking = result.findings.filter(f => meetsThreshold(f.severity, failOn));
        for (const f of blocking.slice(0, 20)) {
            process.stdout.write(`  ${relativeTo(baseDir, f.file)}:${f.line}:${f.column || 1}  ${f.severity}  ${f.message} [${f.rule}]\n`);
        }
        if (blocking.length > 20) process.stdout.write(`  … ${blocking.length - 20} more\n`);
    }

    return result;
}

function realPath(file: string): string {
    try {
        return fs.realpathSync(file);
    } catch {
        return path.resolve(file);
    }
}

/** The baseline file to use, or null. An explicit path must exist. */
export function resolveBaselinePath(baseDir: string, option: string | false | undefined): string | null {
    if (option === false) return null;
    if (typeof option === 'string') {
        const explicit = path.resolve(option);
        if (!fs.existsSync(explicit)) throw new Error(`Baseline file not found: ${explicit}`);
        return explicit;
    }
    const auto = path.join(baseDir, BASELINE_FILENAME);
    return fs.existsSync(auto) ? auto : null;
}

function relativePatch(patch: Patch, baseDir: string, keepContent: boolean): Patch {
    const copy: Patch = { ...patch, file: relativeTo(baseDir, patch.file) };
    if (!keepContent) delete copy.newContent;
    return copy;
}

const SEVERITY_STYLE: Record<string, (s: string) => string> = {
    critical: s => chalk.bgRed.white.bold(s),
    error: s => chalk.red.bold(s),
    warning: s => chalk.yellow(s),
    info: s => chalk.blue(s)
};

function printFindings(findings: Finding[], baseDir: string, verbose: boolean, say: (m?: string) => void): void {
    if (findings.length === 0) {
        say(chalk.green('\n✓ No issues found'));
        return;
    }
    const shown = verbose ? findings : findings.slice(0, MAX_FINDINGS_SHOWN);
    const byFile = new Map<string, Finding[]>();
    for (const f of shown) {
        const rel = relativeTo(baseDir, f.file);
        byFile.set(rel, [...(byFile.get(rel) || []), f]);
    }
    say('');
    for (const [file, list] of byFile) {
        say(chalk.underline(file));
        for (const f of list.sort((a, b) => a.line - b.line)) {
            const style = SEVERITY_STYLE[f.severity] || ((s: string) => s);
            const tags = [f.cwe, f.owasp].filter(Boolean).join(' ');
            say(`  ${chalk.gray(`${f.line}:${f.column || 0}`.padEnd(8))}${style(f.severity.padEnd(8))} ${f.message} ${chalk.gray(f.rule)}` +
                (tags ? chalk.magenta(` ${tags}`) : ''));
            if (verbose && f.recommendation) say(chalk.gray(`          → ${f.recommendation}`));
        }
    }
    if (shown.length < findings.length) {
        say(chalk.gray(`\n  … ${findings.length - shown.length} more (use --verbose or a report to see all)`));
    }
}

function printSummary(record: RunRecord, result: ScanResult, say: (m?: string) => void): void {
    const counts = countBySeverity(result.findings);
    say(chalk.blue.bold('\n📋 Summary'));
    say(chalk.gray(`   Run ID:   ${record.runId}`));
    say(chalk.gray(`   Findings: ${result.findings.length} `) +
        `(${SEVERITY_STYLE.critical(` ${counts.critical} critical `)} ${chalk.red(`${counts.error} error`)}, ` +
        `${chalk.yellow(`${counts.warning} warning`)}, ${chalk.blue(`${counts.info} info`)})`);
    if (result.patchesApplied.length || result.patchesProposed.length || result.patchesRejected.length) {
        say(chalk.gray(`   Patches:  ${result.patchesApplied.length} applied, ${result.patchesProposed.length} proposed, ${result.patchesRejected.length} rejected`));
    }
    if (record.baselinedCount) {
        say(chalk.gray(`   Baseline: ${record.baselinedCount} known finding(s) hidden (--no-baseline shows them)`));
    }
    if (record.toolsUsed.length) say(chalk.gray(`   Tools:    ${record.toolsUsed.join(', ')}`));
    say(chalk.gray(`   Duration: ${(record.durationMs / 1000).toFixed(1)}s`));
    if (result.reportPath) say(chalk.gray(`   Report:   ${result.reportPath}`));

    if (result.patchesApplied.length > 0 && !result.rolledBack) {
        say(chalk.cyan(`\n   Undo these changes any time: fixguard rollback ${record.runId.slice(0, 8)}`));
    }
    if (result.patchesProposed.length > 0) {
        say(chalk.cyan(`   Apply the proposals later: fixguard apply ${record.runId.slice(0, 8)}`));
    }
    say(chalk.gray(`   Full report: fixguard report ${path.relative(process.cwd(), record.baseDir) || '.'} --format html\n`));
}

/**
 * Determine if a finding is fixable in the given mode
 */
export function isFixable(finding: Finding, mode: ExecutionMode): boolean {
    // In safe-fix mode, only fix low-risk issues
    if (mode === ExecutionMode.SAFE_FIX) {
        return finding.severity === 'info' || finding.severity === 'warning';
    }

    // In guided-refactor mode, all issues can be proposed
    if (mode === ExecutionMode.GUIDED_REFACTOR) {
        return true;
    }

    return false;
}

export { reportExtension };
