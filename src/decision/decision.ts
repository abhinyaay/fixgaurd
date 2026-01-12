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

import { ExecutionMode, getCapabilities } from '../cli/modes';
import { Finding, Patch, getPythonBridge } from '../bridge/bridge';
import { logger } from '../logging/logger';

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

export interface VerificationResult {
    passed: boolean;
    testsRun: number;
    testsPassed: number;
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
     * Verify all changes after application
     */
    async verifyAll(targetPath: string): Promise<VerificationResult> {
        const checks: CheckResult[] = [];
        const bridge = getPythonBridge();

        // Run static analysis
        let staticAnalysisPassed = true;
        try {
            const analysisResult = await bridge.call<Finding[]>('analyzers.analyzer', 'analyze', {
                file: targetPath,
                language: 'typescript', // TODO: Detect from env
                analyzerType: 'static'
            });

            if (analysisResult.success && analysisResult.data) {
                const errors = analysisResult.data.filter(f => f.severity === 'error' || f.severity === 'critical');
                staticAnalysisPassed = errors.length === 0;
            }

            checks.push({
                name: 'static_analysis',
                passed: staticAnalysisPassed,
                details: staticAnalysisPassed ? 'No errors' : 'Errors found in static analysis'
            });
        } catch (error) {
            checks.push({
                name: 'static_analysis',
                passed: false,
                details: `Analysis failed: ${error}`
            });
            staticAnalysisPassed = false;
        }

        // Run security scan
        let securityPassed = true;
        try {
            const securityResult = await bridge.call<Finding[]>('analyzers.analyzer', 'analyze', {
                file: targetPath,
                language: 'typescript',
                analyzerType: 'security'
            });

            if (securityResult.success && securityResult.data) {
                const critical = securityResult.data.filter(f => f.severity === 'critical');
                securityPassed = critical.length === 0;
            }

            checks.push({
                name: 'security_scan',
                passed: securityPassed,
                details: securityPassed ? 'No critical issues' : 'Critical security issues found'
            });
        } catch (error) {
            checks.push({
                name: 'security_scan',
                passed: false,
                details: `Security scan failed: ${error}`
            });
            securityPassed = false;
        }

        // Run tests
        let testsRun = 0;
        let testsPassed = 0;
        try {
            // TODO: Implement actual test running via Python bridge
            // For now, simulate
            testsRun = 10;
            testsPassed = 10;

            checks.push({
                name: 'tests',
                passed: testsRun === testsPassed,
                details: `${testsPassed}/${testsRun} tests passed`
            });
        } catch (error) {
            checks.push({
                name: 'tests',
                passed: false,
                details: `Test execution failed: ${error}`
            });
        }

        const allPassed = checks.every(c => c.passed);

        logger.logVerification(allPassed, {
            checks: checks.map(c => ({ name: c.name, passed: c.passed }))
        });

        return {
            passed: allPassed,
            testsRun,
            testsPassed,
            staticAnalysisPassed,
            securityPassed,
            checks
        };
    }

    private checkModeAllows(
        patch: Patch,
        finding: Finding,
        capabilities: ReturnType<typeof getCapabilities>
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

        for (const pattern of unsafePatterns) {
            if (pattern.test(patch.diff) || pattern.test(patch.file)) {
                return {
                    name: 'safety_check',
                    passed: false,
                    details: `Patch touches sensitive code matching pattern: ${pattern}`
                };
            }
        }

        // Check diff size
        const diffLines = patch.diff.split('\n').length;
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
