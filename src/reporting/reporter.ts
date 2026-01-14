/**
 * Report Generator - Human and machine-readable reports
 * 
 * After every execution, generates:
 * - Human-readable report (Markdown)
 * - Machine-readable report (JSON/SARIF for CI)
 * 
 * Reports include:
 * - What was found
 * - What was fixed
 * - What was security-hardened
 * - What was not fixed and why
 * - Suggested improvements
 * - Files requiring review
 * - OWASP categories addressed
 * - Tools used
 * - Execution mode
 * - AI involvement
 */

import * as fs from 'fs';
import * as path from 'path';
import { Finding, Patch } from '../bridge/bridge';
import { logger } from '../logging/logger';

export interface ReportOptions {
    format: 'markdown' | 'json' | 'sarif';
    outputPath?: string;
    runId?: string;
}

export interface ReportData {
    runId: string;
    timestamp: string;
    mode: string;
    environment: {
        languages: string[];
        frameworks: string[];
    };
    findings: Finding[];
    patchesApplied: Patch[];
    patchesProposed: Patch[];
    patchesRejected: Array<{ patch: Patch; reason: string }>;
    securityHardening: {
        checked: string[];
        applied: string[];
        proposed: string[];
    };
    testsRun: number;
    testsPassed: number;
    toolsUsed: string[];
    aiInvolvement: boolean;
    suggestedImprovements: string[];
}

/**
 * Generate a report for the given path
 */
export async function generateReport(
    targetPath: string,
    options: ReportOptions
): Promise<string> {
    const { format, outputPath, runId } = options;

    // Load report data from logs
    const reportData = await loadReportData(targetPath, runId);

    let report: string;

    switch (format) {
        case 'markdown':
            report = generateMarkdownReport(reportData);
            break;
        case 'json':
            report = JSON.stringify(reportData, null, 2);
            break;
        case 'sarif':
            report = generateSarifReport(reportData);
            break;
        default:
            throw new Error(`Unknown format: ${format}`);
    }

    // Save to file if path provided
    if (outputPath) {
        fs.writeFileSync(outputPath, report);
        logger.info('Report saved', { path: outputPath, format });
    } else {
        // Save to default location
        const defaultPath = path.join(targetPath, '.fixguard', 'reports', `${reportData.runId}.${format === 'markdown' ? 'md' : format}`);

        const reportsDir = path.dirname(defaultPath);
        if (!fs.existsSync(reportsDir)) {
            fs.mkdirSync(reportsDir, { recursive: true });
        }

        fs.writeFileSync(defaultPath, report);
        logger.info('Report saved', { path: defaultPath, format });
    }

    return report;
}

/**
 * Load report data from log files
 */
async function loadReportData(targetPath: string, runId?: string): Promise<ReportData> {
    const logsDir = path.join(targetPath, '.fixguard', 'logs');

    // Find the most recent run if no runId specified
    let targetRunId = runId;
    if (!targetRunId && fs.existsSync(logsDir)) {
        const logFiles = fs.readdirSync(logsDir).filter(f => f.endsWith('.json'));
        if (logFiles.length > 0) {
            // Sort by modification time
            const sorted = logFiles.map(f => ({
                name: f,
                time: fs.statSync(path.join(logsDir, f)).mtime.getTime()
            })).sort((a, b) => b.time - a.time);
            targetRunId = sorted[0].name.replace('.json', '');
        }
    }

    if (!targetRunId) {
        // Return empty report data
        return {
            runId: 'no-run',
            timestamp: new Date().toISOString(),
            mode: 'observe',
            environment: { languages: [], frameworks: [] },
            findings: [],
            patchesApplied: [],
            patchesProposed: [],
            patchesRejected: [],
            securityHardening: { checked: [], applied: [], proposed: [] },
            testsRun: 0,
            testsPassed: 0,
            toolsUsed: [],
            aiInvolvement: false,
            suggestedImprovements: []
        };
    }

    // Load log file
    const logPath = path.join(logsDir, `${targetRunId}.json`);
    if (!fs.existsSync(logPath)) {
        throw new Error(`Log file not found: ${logPath}`);
    }

    const logEntries = JSON.parse(fs.readFileSync(logPath, 'utf-8'));

    // Parse log entries into report data
    return parseLogEntries(targetRunId, logEntries);
}

/**
 * Parse log entries into structured report data
 */
function parseLogEntries(runId: string, entries: any[]): ReportData {
    const data: ReportData = {
        runId,
        timestamp: entries[0]?.timestamp || new Date().toISOString(),
        mode: 'observe',
        environment: { languages: [], frameworks: [] },
        findings: [],
        patchesApplied: [],
        patchesProposed: [],
        patchesRejected: [],
        securityHardening: { checked: [], applied: [], proposed: [] },
        testsRun: 0,
        testsPassed: 0,
        toolsUsed: [],
        aiInvolvement: false,
        suggestedImprovements: []
    };

    for (const entry of entries) {
        switch (entry.action) {
            case 'Environment detected':
                if (entry.details) {
                    data.environment.languages = entry.details.languages || [];
                    data.environment.frameworks = entry.details.frameworks || [];
                }
                break;
            case 'Security findings':
                if (entry.details?.findings) {
                    data.findings.push(...entry.details.findings);
                }
                break;
            case 'Patch applied':
                if (entry.details) {
                    data.patchesApplied.push({
                        file: entry.details.file,
                        diff: '',
                        confidence: 1,
                        description: entry.details.description
                    });
                }
                break;
            case 'Verification completed':
                if (entry.details) {
                    data.testsRun = entry.details.testsRun || 0;
                    data.testsPassed = entry.details.testsPassed || 0;
                }
                break;
        }
    }

    return data;
}

/**
 * Generate Markdown report
 */
function generateMarkdownReport(data: ReportData): string {
    const lines: string[] = [];

    lines.push('# FixGuard Analysis Report');
    lines.push('');
    lines.push(`**Run ID:** \`${data.runId}\``);
    lines.push(`**Timestamp:** ${data.timestamp}`);
    lines.push(`**Mode:** ${data.mode}`);
    lines.push('');

    // Environment
    lines.push('## Environment');
    lines.push('');
    lines.push(`- **Languages:** ${data.environment.languages.join(', ') || 'None detected'}`);
    lines.push(`- **Frameworks:** ${data.environment.frameworks.join(', ') || 'None detected'}`);
    lines.push('');

    // Findings Summary
    lines.push('## Findings Summary');
    lines.push('');

    const bySeverity = groupBy(data.findings, 'severity');
    lines.push(`| Severity | Count |`);
    lines.push(`|----------|-------|`);
    lines.push(`| Critical | ${bySeverity.critical?.length || 0} |`);
    lines.push(`| Error | ${bySeverity.error?.length || 0} |`);
    lines.push(`| Warning | ${bySeverity.warning?.length || 0} |`);
    lines.push(`| Info | ${bySeverity.info?.length || 0} |`);
    lines.push('');

    // Security Findings
    const securityFindings = data.findings.filter(f => f.cwe || f.owasp);
    if (securityFindings.length > 0) {
        lines.push('## Security Findings');
        lines.push('');
        for (const finding of securityFindings) {
            lines.push(`- **${finding.rule}** (${finding.severity})`);
            lines.push(`  - ${finding.message}`);
            if (finding.cwe) lines.push(`  - CWE: ${finding.cwe}`);
            if (finding.owasp) lines.push(`  - OWASP: ${finding.owasp}`);
        }
        lines.push('');
    }

    // Patches Applied
    if (data.patchesApplied.length > 0) {
        lines.push('## Changes Applied');
        lines.push('');
        for (const patch of data.patchesApplied) {
            lines.push(`- ✓ \`${patch.file}\`: ${patch.description}`);
        }
        lines.push('');
    }

    // Patches Proposed
    if (data.patchesProposed.length > 0) {
        lines.push('## Proposed Changes (Requires Approval)');
        lines.push('');
        for (const patch of data.patchesProposed) {
            lines.push(`- 📝 \`${patch.file}\`: ${patch.description}`);
        }
        lines.push('');
    }

    // Patches Rejected
    if (data.patchesRejected.length > 0) {
        lines.push('## Rejected Changes');
        lines.push('');
        for (const { patch, reason } of data.patchesRejected) {
            lines.push(`- ✗ \`${patch.file}\`: ${patch.description}`);
            lines.push(`  - Reason: ${reason}`);
        }
        lines.push('');
    }

    // Test Results
    lines.push('## Test Results');
    lines.push('');
    lines.push(`- Tests run: ${data.testsRun}`);
    lines.push(`- Tests passed: ${data.testsPassed}`);
    lines.push(`- Status: ${data.testsRun === data.testsPassed ? '✓ All passed' : '✗ Some failed'}`);
    lines.push('');

    // Suggested Improvements
    if (data.suggestedImprovements.length > 0) {
        lines.push('## Suggested Improvements');
        lines.push('');
        for (const suggestion of data.suggestedImprovements) {
            lines.push(`- ${suggestion}`);
        }
        lines.push('');
    }

    // Footer
    lines.push('---');
    lines.push('');
    lines.push(`*Generated by FixGuard v0.1.0*`);
    lines.push(`*AI Involvement: ${data.aiInvolvement ? 'Yes (proposals only)' : 'No'}*`);

    return lines.join('\n');
}

/**
 * Generate SARIF report for CI integration
 */
function generateSarifReport(data: ReportData): string {
    const sarif = {
        $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json',
        version: '2.1.0',
        runs: [{
            tool: {
                driver: {
                    name: 'FixGuard',
                    version: '0.1.0',
                    informationUri: 'https://github.com/your-org/fixguard',
                    rules: data.findings.map(f => ({
                        id: f.rule,
                        shortDescription: { text: f.message },
                        defaultConfiguration: {
                            level: f.severity === 'critical' || f.severity === 'error' ? 'error' :
                                f.severity === 'warning' ? 'warning' : 'note'
                        },
                        properties: {
                            cwe: f.cwe,
                            owasp: f.owasp
                        }
                    }))
                }
            },
            results: data.findings.map(f => ({
                ruleId: f.rule,
                level: f.severity === 'critical' || f.severity === 'error' ? 'error' :
                    f.severity === 'warning' ? 'warning' : 'note',
                message: { text: f.message },
                locations: [{
                    physicalLocation: {
                        artifactLocation: { uri: 'unknown' },
                        region: { startLine: f.line, startColumn: f.column || 1 }
                    }
                }]
            }))
        }]
    };

    return JSON.stringify(sarif, null, 2);
}

function groupBy<T>(array: T[], key: keyof T): Record<string, T[]> {
    return array.reduce((acc, item) => {
        const k = String(item[key]);
        if (!acc[k]) acc[k] = [];
        acc[k].push(item);
        return acc;
    }, {} as Record<string, T[]>);
}
