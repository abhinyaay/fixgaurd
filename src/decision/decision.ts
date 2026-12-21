/**
 * Decision Engine - The Judge
 * 
 * A change is accepted ONLY if:
 * 1. Static analysis passes
 * 2. Security findings are resolved or improved
 * 3. All tests pass
 * 4. Existing behavior is preserved
 * 5. Policy rules allow the change
 * 
 * If any check fails:
 * - Revert changes
 * - Log the reason
 * - Report clearly
 */

import * as path from 'path';
import { ExecutionMode, getCapabilities } from '../cli/modes';
import { Finding, Patch } from '../bridge/bridge';
import { logger } from '../logging/logger';
import { TestResult, detectTestFrameworks, runTestSuites } from '../testing/test-runner';
import { severityRank } from '../core/severity';

export interface Decision {
    approved: boolean;
    reason: string;
    checks: CheckResult[];
}

export interface CheckResult {
    name: string;
    passed: boolean;
    details?: string;
}

export interface VerificationContext {
    /** Re-runs analysis on the current state of the code */
    analyze: () => Promise<Finding[]>;
    /** Findings before any fix was applied */
    baseline: Finding[];
    /** Whether to run the project's test suite */
    runTests: boolean;
    /** Test results before any fix was applied */
    baselineTests?: TestResult;
}

/**
 * Error/critical findings present after fixing that were not present before.
 * Compared by file + rule counts, since fixes shift line numbers.
 */
export function findNewIssues(before: Finding[], after: Finding[]): Finding[] {
    const key = (f: Finding) => `${f.file}|${f.rule}`;
    const serious = (f: Finding) => severityRank(f.severity) >= severityRank('error');
    const remaining = new Map<string, number>();
    for (const f of before.filter(serious)) remaining.set(key(f), (remaining.get(key(f)) || 0) + 1);
    const introduced: Finding[] = [];
    for (const f of after.filter(serious)) {
        const left = remaining.get(key(f)) || 0;
        if (left > 0) remaining.set(key(f), left - 1);
        else introduced.push(f);
    }
    return introduced;
}

export interface VerificationResult {
    passed: boolean;
    testsRun: number;
    testsPassed: number;
    testsSkippedReason?: string;
    staticAnalysisPassed: boolean;
    securityPassed: boolean;
    checks: CheckResult[];
}

export class DecisionEngine {
    private mode: ExecutionMode;

    constructor(mode: ExecutionMode) {
        this.mode = mode;
    }

    /**
     * Evaluate if a patch should be applied
     */
    async evaluate(patch: Patch, finding: Finding): Promise<Decision> {
        const checks: CheckResult[] = [];
        const capabilities = getCapabilities(this.mode);

        // Check 1: Mode allows this type of fix
        const modeCheck = this.checkModeAllows(patch, finding, capabilities);
        checks.push(modeCheck);
        if (!modeCheck.passed) {
            return { approved: false, reason: modeCheck.details || 'Mode does not allow this fix', checks };
        }

        // Check 2: Confidence threshold
        const confidenceCheck = this.checkConfidence(patch);
        checks.push(confidenceCheck);
        if (!confidenceCheck.passed) {
            return { approved: false, reason: confidenceCheck.details || 'Low confidence fix', checks };
        }

        // Check 3: Severity appropriateness
        const severityCheck = this.checkSeverityAppropriate(finding, capabilities);
        checks.push(severityCheck);
        if (!severityCheck.passed) {
            return { approved: false, reason: severityCheck.details || 'Severity not appropriate for auto-fix', checks };
        }

        // Check 4: Safe fix heuristics
        const safetyCheck = await this.checkSafety(patch);
        checks.push(safetyCheck);
        if (!safetyCheck.passed) {
            return { approved: false, reason: safetyCheck.details || 'Fix deemed unsafe', checks };
        }

        logger.debug('Patch approved by decision engine', {
            file: patch.file,
            description: patch.description,
            checks: checks.map(c => ({ name: c.name, passed: c.passed }))
        });

        return {
            approved: true,
            reason: 'All checks passed',
            checks
        };
    }

    /**
     * Verify the codebase after fixes were applied.
     *
     * Passes only when the fixes introduced no new error/critical findings
     * (compared with the pre-fix baseline) and the test suite is not worse
     * than before. Nothing is simulated: if no test suite exists, that is
     * reported as skipped rather than "passed".
     */
    async verifyAll(targetPath: string, context: VerificationContext): Promise<VerificationResult> {
        const checks: CheckResult[] = [];

        // Static analysis + security: compare against the baseline
        let staticAnalysisPassed = true;
        let securityPassed = true;
        try {
            const after = await context.analyze();
            const introduced = findNewIssues(context.baseline, after);
            const newSecurity = introduced.filter(f => f.cwe || f.owasp);
            const newStatic = introduced.filter(f => !(f.cwe || f.owasp));
            staticAnalysisPassed = newStatic.length === 0;
            securityPassed = newSecurity.length === 0;

            checks.push({
                name: 'static_analysis',
                passed: staticAnalysisPassed,
                details: staticAnalysisPassed
                    ? 'No new errors introduced'
                    : `New errors: ${newStatic.map(f => `${f.rule} (${f.file}:${f.line})`).join(', ')}`
            });
            checks.push({
                name: 'security_scan',
                passed: securityPassed,
                details: securityPassed
                    ? 'No new security issues introduced'
                    : `New security issues: ${newSecurity.map(f => `${f.rule} (${f.file}:${f.line})`).join(', ')}`
            });
        } catch (error) {
            staticAnalysisPassed = false;
            securityPassed = false;
            checks.push({ name: 'static_analysis', passed: false, details: `Analysis failed: ${error}` });
        }

        // Tests
        let testsRun = 0;
        let testsPassed = 0;
        let testsSkippedReason: string | undefined;
        const frameworks = detectTestFrameworks(targetPath);
        if (!context.runTests) {
            testsSkippedReason = 'Test run disabled in configuration';
        } else if (frameworks.length === 0) {
            testsSkippedReason = 'No test suite detected';
        } else {
            try {
                const result = await runTestSuites(targetPath, frameworks);
                testsRun = result.total;
                testsPassed = result.passed_count;
                // Judge each suite against its own baseline: a suite may keep
                // its pre-existing failures, but may not get worse.
                const verdicts = (result.suites || []).map(({ framework, result: after }) => {
                    const before = context.baselineTests?.suites?.find(s => s.framework === framework)?.result;
                    const notWorse = !!before && !before.passed && after.failed <= before.failed && after.total >= before.total;
                    return { framework, after, ok: after.passed || notWorse, notWorse };
                });
                const passed = verdicts.every(v => v.ok);
                const label = frameworks.join(' + ');
                const broken = verdicts.filter(v => !v.ok);
                checks.push({
                    name: 'tests',
                    passed,
                    details: result.passed
                        ? `${testsPassed}/${testsRun} tests passed (${label})`
                        : passed
                            ? `${result.failed} test(s) failing, same as before the fixes`
                            : broken.map(v => `${v.after.failed} test(s) failing after fixes (${v.framework})`).join('; ')
                });
            } catch (error) {
                checks.push({ name: 'tests', passed: false, details: `Test execution failed: ${error}` });
            }
        }
        if (testsSkippedReason) {
            checks.push({ name: 'tests', passed: true, details: `Skipped: ${testsSkippedReason}` });
        }

        const allPassed = checks.every(c => c.passed);

        logger.logVerification(allPassed, {
            testsRun,
            testsPassed,
            checks: checks.map(c => ({ name: c.name, passed: c.passed, details: c.details }))
        });

        return {
            passed: allPassed,
            testsRun,
            testsPassed,
            testsSkippedReason,
            staticAnalysisPassed,
            securityPassed,
            checks
        };
    }

    private checkModeAllows(
        _patch: Patch,
        finding: Finding,
        _capabilities: ReturnType<typeof getCapabilities>
    ): CheckResult {
        // In CI mode, no auto-fixes allowed
        if (this.mode === ExecutionMode.CI) {
            return {
                name: 'mode_check',
                passed: false,
                details: 'CI mode does not allow auto-fixes'
            };
        }

        // In observe mode, no changes allowed
        if (this.mode === ExecutionMode.OBSERVE) {
            return {
                name: 'mode_check',
                passed: false,
                details: 'Observe mode is read-only'
            };
        }

        // In safe-fix mode, only low-risk fixes
        if (this.mode === ExecutionMode.SAFE_FIX) {
            if (finding.severity === 'error' || finding.severity === 'critical') {
                return {
                    name: 'mode_check',
                    passed: false,
                    details: 'Safe-fix mode only allows low-risk (info/warning) fixes'
                };
            }
        }

        return {
            name: 'mode_check',
            passed: true
        };
    }

    private checkConfidence(patch: Patch): CheckResult {
        // Require high confidence for auto-fixes
        const threshold = this.mode === ExecutionMode.SAFE_FIX ? 0.9 : 0.7;

        return {
            name: 'confidence_check',
            passed: patch.confidence >= threshold,
            details: patch.confidence >= threshold
                ? `Confidence ${patch.confidence} meets threshold ${threshold}`
                : `Confidence ${patch.confidence} below threshold ${threshold}`
        };
    }

    private checkSeverityAppropriate(
        finding: Finding,
        capabilities: ReturnType<typeof getCapabilities>
    ): CheckResult {
        // Safe-fix mode should not auto-fix critical issues
        if (!capabilities.canRefactor && (finding.severity === 'critical' || finding.severity === 'error')) {
            return {
                name: 'severity_check',
                passed: false,
                details: `${finding.severity} severity issues require guided-refactor mode`
            };
        }

        return {
            name: 'severity_check',
            passed: true
        };
    }

    private async checkSafety(patch: Patch): Promise<CheckResult> {
        // Heuristics for safe fixes:
        // - No changes to authentication/authorization code
        // - No changes to payment processing
        // - No changes to data deletion logic
        // - Maximum diff size limit

        const unsafePatterns = [
            /authenticate/i,
            /authorize/i,
            /password/i,
            /payment/i,
            /delete.*user/i,
            /drop.*table/i,
            /rm\s+-rf/i
        ];

        // Only the lines the patch actually changes matter, not the
        // surrounding context lines of the diff.
        const changedLines = patch.diff
            .split('\n')
            .filter(l => (l.startsWith('+') || l.startsWith('-')) && !l.startsWith('+++') && !l.startsWith('---'))
            .join('\n');

        for (const pattern of unsafePatterns) {
            if (pattern.test(changedLines) || pattern.test(path.basename(patch.file))) {
                return {
                    name: 'safety_check',
                    passed: false,
                    details: `Patch touches sensitive code matching pattern: ${pattern}`
                };
            }
        }

        // Check diff size (changed lines only)
        const diffLines = changedLines.split('\n').filter(Boolean).length;
        if (diffLines > 100) {
            return {
                name: 'safety_check',
                passed: false,
                details: `Patch too large (${diffLines} lines) for safe-fix mode`
            };
        }

        return {
            name: 'safety_check',
            passed: true
        };
    }
}
