/**
 * Core Scanner - Main orchestration for FixGuard workflow
 * 
 * Follows strict order:
 * 1. Detect environment
 * 2. Select tools deterministically
 * 3. Run static analysis
 * 4. Run security scanning
 * 5. Review security hardening opportunities
 * 6. Design tests
 * 7. Run tests
 * 8. Generate fix/refactor proposal
 * 9. Apply patch (if allowed)
 * 10. Re-run tools & tests
 * 11. Accept or rollback
 * 12. Generate reports & logs
 */

import chalk from 'chalk';
import ora from 'ora';
import { ExecutionMode, getCapabilities } from '../cli/modes';
import { detectEnvironment, Environment } from '../detection/detector';
import { createSnapshot, applyPatches, revertToSnapshot } from '../snapshots/snapshot';
import { DecisionEngine, Decision } from '../decision/decision';
import { getPythonBridge, Finding, Patch } from '../bridge/bridge';
import { logger } from '../logging/logger';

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
}

export async function runScan(
    targetPath: string,
    mode: ExecutionMode,
    configPath?: string
): Promise<ScanResult> {
    const runId = logger.startRun();
    const capabilities = getCapabilities(mode);
    const bridge = getPythonBridge();
    const decision = new DecisionEngine(mode);

    const result: ScanResult = {
        exitCode: 0,
        runId,
        environment: {} as Environment,
        findings: [],
        patchesApplied: [],
        patchesProposed: [],
        patchesRejected: [],
        securityHardening: {
            checked: [],
            applied: [],
            proposed: []
        },
        testsRun: 0,
        testsPassed: 0
    };

    try {
        // Step 1: Create snapshot
        const spinner = ora('Creating snapshot...').start();
        await createSnapshot(runId, targetPath);
        spinner.succeed('Snapshot created');
        logger.info('Snapshot created', { runId, targetPath });

        // Step 2: Detect environment
        spinner.start('Detecting environment...');
        result.environment = await detectEnvironment(targetPath);
        spinner.succeed(`Environment detected: ${result.environment.languages.join(', ')}`);
        logger.logEnvironment(result.environment as unknown as Record<string, unknown>);

        // Step 3: Run static analysis
        spinner.start('Running static analysis...');
        for (const lang of result.environment.languages) {
            const analysisResult = await bridge.analyze({
                file: targetPath,
                language: lang,
                analyzerType: 'static'
            });
            if (analysisResult.success && analysisResult.data) {
                result.findings.push(...analysisResult.data);
            }
        }
        spinner.succeed(`Static analysis complete: ${result.findings.length} findings`);

        // Step 4: Run security scanning
        spinner.start('Running security scan...');
        for (const lang of result.environment.languages) {
            const securityResult = await bridge.analyze({
                file: targetPath,
                language: lang,
                analyzerType: 'security'
            });
            if (securityResult.success && securityResult.data) {
                result.findings.push(...securityResult.data);
            }
        }
        const securityFindings = result.findings.filter(f => f.cwe || f.owasp);
        spinner.succeed(`Security scan complete: ${securityFindings.length} security findings`);
        logger.logSecurityFindings(securityFindings);

        // Step 5: Review security hardening opportunities
        spinner.start('Analyzing security hardening opportunities...');
        const hardeningResult = await bridge.analyzeSecurityHardening(targetPath);
        if (hardeningResult.success && hardeningResult.data) {
            result.securityHardening.checked = hardeningResult.data.map(f => f.rule);
        }
        spinner.succeed('Security hardening analysis complete');

        // Step 6-10: Generate and apply fixes (if mode allows)
        if (capabilities.canAutoFix || capabilities.canRefactor) {
            spinner.start('Generating fixes...');

            for (const finding of result.findings) {
                // Only process fixable findings
                if (!isFixable(finding, mode)) continue;

                const fixResult = await bridge.generateFix({
                    file: finding.file || targetPath,
                    finding,
                    mode: capabilities.canRefactor ? 'guided-refactor' : 'safe-fix'
                });

                if (fixResult.success && fixResult.data) {
                    const patch = fixResult.data;

                    // Decision engine evaluates if patch should be applied
                    const verdict = await decision.evaluate(patch, finding);

                    if (verdict.approved) {
                        if (capabilities.requiresApproval) {
                            // Guided refactor mode - propose only
                            result.patchesProposed.push(patch);
                            console.log(chalk.yellow(`\n📝 Proposed: ${patch.description}`));
                        } else {
                            // Safe-fix mode - apply automatically
                            await applyPatches([patch]);
                            result.patchesApplied.push(patch);
                            logger.logPatchApplied(patch.file, patch.description);
                            console.log(chalk.green(`\n✓ Applied: ${patch.description}`));
                        }
                    } else {
                        result.patchesRejected.push(patch);
                        logger.info('Patch rejected', {
                            file: patch.file,
                            reason: verdict.reason
                        });
                    }
                }
            }

            spinner.succeed('Fix generation complete');
        }

        // Verify changes if any were applied
        if (result.patchesApplied.length > 0) {
            spinner.start('Verifying changes...');

            const verification = await decision.verifyAll(targetPath);
            logger.logVerification(verification.passed, {
                testsRun: verification.testsRun,
                testsPassed: verification.testsPassed
            });

            result.testsRun = verification.testsRun;
            result.testsPassed = verification.testsPassed;

            if (!verification.passed) {
                // Rollback on verification failure
                spinner.fail('Verification failed - rolling back changes');
                await revertToSnapshot(runId);
                logger.logRollback(runId, true);
                result.exitCode = 1;
            } else {
                spinner.succeed('All verifications passed');
            }
        }

        // CI mode: fail on high/critical severity
        if (mode === ExecutionMode.CI) {
            const criticalFindings = result.findings.filter(
                f => f.severity === 'critical' || f.severity === 'error'
            );
            if (criticalFindings.length > 0) {
                result.exitCode = 1;
                console.log(chalk.red(`\n✗ CI failed: ${criticalFindings.length} high/critical issues found`));
            }
        }

        // Summary
        console.log(chalk.blue.bold('\n📋 Summary'));
        console.log(chalk.gray(`   Run ID: ${runId}`));
        console.log(chalk.gray(`   Findings: ${result.findings.length}`));
        console.log(chalk.gray(`   Patches Applied: ${result.patchesApplied.length}`));
        console.log(chalk.gray(`   Patches Proposed: ${result.patchesProposed.length}`));

        // Feedback link
        console.log(chalk.cyan('\n💬 Feedback: https://fixgaurd.online/feedback'));
        console.log(chalk.gray(`   Or email: feedback@fixgaurd.online\n`));

        // Log the feedback link
        logger.info('Scan completed', {
            runId,
            findings: result.findings.length,
            feedbackUrl: 'https://fixgaurd.online/feedback'
        });

    } catch (error) {
        logger.error('Scan failed', { error: error instanceof Error ? error.message : String(error) });
        result.exitCode = 1;

        // Attempt rollback on error
        try {
            await revertToSnapshot(runId);
            logger.logRollback(runId, true);
        } catch {
            logger.error('Rollback failed', { runId });
        }
    } finally {
        logger.endRun();
    }

    return result;
}

/**
 * Determine if a finding is fixable in the given mode
 */
function isFixable(finding: Finding, mode: ExecutionMode): boolean {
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
