/**
 * Report Generator - Human and machine-readable reports
 *
 * Formats:
 * - markdown  (human readable, good for PR comments)
 * - html      (self-contained page, no external assets)
 * - json      (the full run record)
 * - sarif     (SARIF 2.1.0 for GitHub code scanning and other CI tools)
 * - summary   (short markdown for pull request comments and CI job summaries)
 */

import * as fs from 'fs';
import * as path from 'path';
import { Finding } from '../bridge/bridge';
import { logger } from '../logging/logger';
import { RunRecord, loadRun } from '../core/run-store';
import { countBySeverity, isSecurityFinding } from '../core/findings';
import { severityRank } from '../core/severity';
import { HOMEPAGE, VERSION } from '../version';

export type ReportFormat = 'markdown' | 'json' | 'sarif' | 'html' | 'summary';

export const REPORT_FORMATS: ReportFormat[] = ['markdown', 'json', 'sarif', 'html', 'summary'];

/** Marker that lets CI find and update its previous comment */
export const SUMMARY_MARKER = '<!-- fixguard-summary -->';

export interface ReportOptions {
    format: ReportFormat | string;
    outputPath?: string;
    runId?: string;
}

export function parseReportFormat(value: string): ReportFormat {
    const normalized = value.toLowerCase();
    if (normalized === 'md') return 'markdown';
    if ((REPORT_FORMATS as string[]).includes(normalized)) return normalized as ReportFormat;
    throw new Error(`Unknown format: ${value}. Valid formats: ${REPORT_FORMATS.join(', ')}`);
}

export function reportExtension(format: ReportFormat): string {
    return format === 'markdown' || format === 'summary' ? 'md' : format === 'sarif' ? 'sarif.json' : format;
}

/**
 * Generate a report for the given path from a stored run (latest by default).
 * Returns the path the report was written to.
 */
export async function generateReport(targetPath: string, options: ReportOptions): Promise<string> {
    const format = parseReportFormat(String(options.format));
    const baseDir = path.resolve(targetPath);
    const record = loadRun(baseDir, options.runId);

    if (!record) {
        throw new Error(options.runId
            ? `No run found with ID ${options.runId} in ${baseDir}/.fixguard/runs`
            : `No scans found in ${baseDir}. Run "fixguard scan ${targetPath}" first.`);
    }

    const report = renderReport(record, format);
    const outputPath = options.outputPath
        ? path.resolve(options.outputPath)
        : path.join(baseDir, '.fixguard', 'reports', `${record.runId}.${reportExtension(format)}`);

    fs.mkdirSync(path.dirname(outputPath), { recursive: true });
    fs.writeFileSync(outputPath, report);
    logger.info('Report saved', { path: outputPath, format });
    return outputPath;
}

export function renderReport(record: RunRecord, format: ReportFormat): string {
    switch (format) {
        case 'markdown':
            return generateMarkdownReport(record);
        case 'json':
            return JSON.stringify(record, null, 2);
        case 'sarif':
            return generateSarifReport(record);
        case 'html':
            return generateHtmlReport(record);
        case 'summary':
            return generateSummaryReport(record);
        default:
            throw new Error(`Unknown format: ${format}`);
    }
}

function location(f: Finding): string {
    return f.line ? `${f.file}:${f.line}` : `${f.file}`;
}

function mdEscape(text: string): string {
    return String(text).replace(/\|/g, '\\|').replace(/\n/g, ' ');
}

/**
 * Generate Markdown report
 */
export function generateMarkdownReport(data: RunRecord): string {
    const lines: string[] = [];
    const counts = countBySeverity(data.findings);

    lines.push('# FixGuard Analysis Report', '');
    lines.push(`**Run ID:** \`${data.runId}\`  `);
    lines.push(`**Date:** ${data.startedAt}  `);
    lines.push(`**Mode:** ${data.mode}  `);
    lines.push(`**Target:** \`${data.targetPath}\``, '');

    lines.push('## Environment', '');
    lines.push(`- **Languages:** ${data.environment.languages.join(', ') || 'None detected'}`);
    lines.push(`- **Frameworks:** ${data.environment.frameworks.join(', ') || 'None detected'}`);
    lines.push(`- **Tools used:** ${data.toolsUsed.join(', ') || 'None'}`, '');

    if (data.warnings.length) {
        lines.push('## Warnings', '');
        for (const w of data.warnings) lines.push(`- ⚠️ ${w}`);
        lines.push('');
    }

    lines.push('## Findings Summary', '');
    lines.push('| Severity | Count |', '|----------|-------|');
    lines.push(`| 🔴 Critical | ${counts.critical} |`);
    lines.push(`| 🟠 Error | ${counts.error} |`);
    lines.push(`| 🟡 Warning | ${counts.warning} |`);
    lines.push(`| 🔵 Info | ${counts.info} |`);
    if (data.suppressedCount) lines.push('', `_${data.suppressedCount} finding(s) suppressed by configuration or inline comments._`);
    if (data.baselinedCount) lines.push('', `_${data.baselinedCount} known finding(s) hidden by the baseline._`);
    if (data.changedScope) lines.push('', `_Limited to ${data.changedScope.files} file(s) changed since ${data.changedScope.ref}._`);
    lines.push('');

    const security = data.findings.filter(isSecurityFinding);
    if (security.length > 0) {
        lines.push('## Security Findings', '');
        lines.push('| Severity | Rule | Location | Message | CWE | OWASP |', '|---|---|---|---|---|---|');
        for (const f of security) {
            lines.push(`| ${f.severity} | \`${f.rule}\` | \`${location(f)}\` | ${mdEscape(f.message)} | ${f.cwe || ''} | ${f.owasp || ''} |`);
        }
        lines.push('');
    }

    const other = data.findings.filter(f => !isSecurityFinding(f));
    if (other.length > 0) {
        lines.push('## Code Quality Findings', '');
        lines.push('| Severity | Rule | Location | Message |', '|---|---|---|---|');
        for (const f of other) {
            lines.push(`| ${f.severity} | \`${f.rule}\` | \`${location(f)}\` | ${mdEscape(f.message)} |`);
        }
        lines.push('');
    }

    if (data.patchesApplied.length > 0) {
        lines.push('## Changes Applied', '');
        for (const patch of data.patchesApplied) lines.push(`- ✅ \`${patch.file}\`: ${patch.description}`);
        if (data.rolledBack) lines.push('', '> ⏪ All changes from this run were **rolled back** because verification failed.');
        lines.push('');
    }

    if (data.patchesProposed.length > 0) {
        lines.push('## Proposed Changes (Requires Approval)', '');
        for (const patch of data.patchesProposed) {
            lines.push(`- 📝 \`${patch.file}\`: ${patch.description}`);
            if (patch.diff) lines.push('', '```diff', patch.diff.trimEnd(), '```', '');
        }
        lines.push(`Apply them with \`fixguard apply ${data.runId.slice(0, 8)}\`.`, '');
    }

    if (data.patchesRejected.length > 0) {
        lines.push('## Rejected Changes', '');
        for (const { patch, reason } of data.patchesRejected) {
            lines.push(`- ✗ \`${patch.file}\`: ${patch.description} — ${reason}`);
        }
        lines.push('');
    }

    if (data.verification) {
        lines.push('## Verification', '');
        for (const check of data.verification.checks) {
            lines.push(`- ${check.passed ? '✅' : '❌'} **${check.name}**: ${check.details || ''}`);
        }
        lines.push('');
    }

    const improvements = suggestedImprovements(data);
    if (improvements.length) {
        lines.push('## Suggested Improvements', '');
        for (const s of improvements) lines.push(`- ${s}`);
        lines.push('');
    }

    lines.push('---', '');
    lines.push(`*Generated by [FixGuard](${HOMEPAGE}) v${data.version || VERSION}*  `);
    lines.push(`*AI involvement: ${data.aiInvolvement ? 'Yes (proposals only)' : 'No'}*`);
    return lines.join('\n') + '\n';
}

export function suggestedImprovements(data: RunRecord): string[] {
    const out: string[] = [];
    const rules = new Set(data.findings.map(f => f.rule));
    if (rules.has('secret-detection')) out.push('Move hardcoded secrets to environment variables or a secret manager, then rotate the exposed keys.');
    if (rules.has('sql-injection')) out.push('Use parameterized queries or an ORM for every database call that includes user input.');
    if (rules.has('missing-input-validation')) out.push('Validate request input with a schema library (Zod, Joi, Pydantic).');
    if (rules.has('missing-rate-limiting')) out.push('Add rate limiting to public endpoints (express-rate-limit, slowapi, flask-limiter).');
    if (rules.has('potential-xss')) out.push('Escape or sanitize user-controlled HTML before rendering it.');
    if (data.tools && !data.tools.eslint && data.environment.languages.some(l => l === 'javascript' || l === 'typescript')) {
        out.push('Install ESLint in the project for deeper JavaScript/TypeScript analysis.');
    }
    if (data.tools && data.environment.languages.includes('python') && (!data.tools.ruff || !data.tools.bandit)) {
        out.push('Install Ruff and Bandit (pip install ruff bandit) for deeper Python analysis.');
    }
    if (data.tests.framework === 'unknown') out.push('Add a test suite so FixGuard can verify fixes against real tests.');
    return out;
}

function sarifLevel(severity: string): 'error' | 'warning' | 'note' {
    return severity === 'critical' || severity === 'error' ? 'error' : severity === 'warning' ? 'warning' : 'note';
}

/**
 * Generate SARIF 2.1.0 report for CI integration
 */
export function generateSarifReport(data: RunRecord): string {
    // SARIF requires each rule id to appear once in the driver's rule list
    const rules = new Map<string, Finding>();
    for (const f of data.findings) {
        const existing = rules.get(f.rule);
        if (!existing || severityRank(f.severity) > severityRank(existing.severity)) rules.set(f.rule, f);
    }
    const ruleIds = Array.from(rules.keys());

    const sarif = {
        $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
        version: '2.1.0',
        runs: [{
            tool: {
                driver: {
                    name: 'FixGuard',
                    version: data.version || VERSION,
                    informationUri: HOMEPAGE,
                    rules: ruleIds.map(id => {
                        const f = rules.get(id) as Finding;
                        const tags = [f.cwe, f.owasp, f.category].filter(Boolean);
                        return {
                            id,
                            shortDescription: { text: f.message || id },
                            defaultConfiguration: { level: sarifLevel(f.severity) },
                            ...(f.recommendation ? { help: { text: f.recommendation } } : {}),
                            properties: {
                                tags,
                                ...(f.severity === 'critical' ? { 'security-severity': '9.0' } :
                                    f.severity === 'error' && isSecurityFinding(f) ? { 'security-severity': '7.0' } : {})
                            }
                        };
                    })
                }
            },
            results: data.findings.map(f => ({
                ruleId: f.rule,
                ruleIndex: ruleIds.indexOf(f.rule),
                level: sarifLevel(f.severity),
                message: { text: f.message || f.rule },
                locations: [{
                    physicalLocation: {
                        artifactLocation: { uri: (f.file || '').split(path.sep).join('/') },
                        region: { startLine: Math.max(1, f.line || 1), startColumn: Math.max(1, f.column || 1) }
                    }
                }]
            }))
        }]
    };

    return JSON.stringify(sarif, null, 2);
}

function esc(text: unknown): string {
    return String(text ?? '')
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;');
}

/**
 * Self-contained HTML report (no external scripts, fonts or styles)
 */
export function generateHtmlReport(data: RunRecord): string {
    const counts = countBySeverity(data.findings);
    const rows = data.findings.map(f => `
        <tr data-sev="${esc(f.severity)}">
          <td><span class="sev ${esc(f.severity)}">${esc(f.severity)}</span></td>
          <td><code>${esc(f.rule)}</code></td>
          <td><code>${esc(location(f))}</code></td>
          <td>${esc(f.message)}${f.recommendation ? `<div class="rec">${esc(f.recommendation)}</div>` : ''}</td>
          <td>${esc([f.cwe, f.owasp].filter(Boolean).join(' · '))}</td>
        </tr>`).join('');

    const patchList = (title: string, patches: Array<{ file: string; description: string; diff?: string }>, extra?: (i: number) => string) =>
        patches.length === 0 ? '' : `
      <h2>${esc(title)}</h2>
      ${patches.map((p, i) => `
        <details><summary><code>${esc(p.file)}</code> — ${esc(p.description)}${extra ? extra(i) : ''}</summary>
        ${p.diff ? `<pre class="diff">${p.diff.split('\n').map(l =>
            `<span class="${l.startsWith('+') && !l.startsWith('+++') ? 'add' : l.startsWith('-') && !l.startsWith('---') ? 'del' : ''}">${esc(l)}</span>`).join('\n')}</pre>` : ''}
        </details>`).join('')}`;

    const improvements = suggestedImprovements(data);

    return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>FixGuard report</title>
<style>
  :root { --bg:#ffffff; --fg:#1d2433; --muted:#667085; --line:#e4e7ec; --card:#f8f9fb;
          --crit:#b42318; --err:#d92d20; --warn:#b54708; --info:#175cd3; --add:#e7f6ec; --del:#fdecea; }
  @media (prefers-color-scheme: dark) {
    :root { --bg:#0f1115; --fg:#e6e8ec; --muted:#98a2b3; --line:#2a2f3a; --card:#161a21;
            --crit:#f97066; --err:#fda29b; --warn:#fdb022; --info:#84adff; --add:#0f2e1c; --del:#3b1614; }
  }
  * { box-sizing: border-box; }
  body { margin:0; background:var(--bg); color:var(--fg); font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; }
  main { max-width: 1100px; margin: 0 auto; padding: 24px 16px 64px; }
  h1 { font-size: 22px; margin: 0 0 4px; } h2 { font-size: 16px; margin: 32px 0 8px; }
  .meta { color: var(--muted); font-size: 13px; }
  .cards { display:grid; grid-template-columns: repeat(auto-fit,minmax(140px,1fr)); gap:12px; margin-top:20px; }
  .card { background:var(--card); border:1px solid var(--line); border-radius:10px; padding:12px 14px; cursor:pointer; }
  .card b { display:block; font-size:24px; } .card.active { outline:2px solid var(--info); }
  table { width:100%; border-collapse:collapse; margin-top:8px; }
  th, td { text-align:left; padding:8px; border-bottom:1px solid var(--line); vertical-align:top; }
  th { font-size:12px; color:var(--muted); font-weight:600; }
  code { font-family: ui-monospace,SFMono-Regular,Menlo,monospace; font-size:12px; word-break: break-all; }
  .sev { font-size:11px; font-weight:700; text-transform:uppercase; }
  .sev.critical { color:var(--crit); } .sev.error { color:var(--err); } .sev.warning { color:var(--warn); } .sev.info { color:var(--info); }
  .rec { color:var(--muted); font-size:12px; margin-top:2px; }
  .warn { background:var(--card); border-left:3px solid var(--warn); padding:6px 10px; margin:6px 0; }
  details { background:var(--card); border:1px solid var(--line); border-radius:8px; padding:8px 12px; margin:8px 0; }
  pre.diff { overflow:auto; font-size:12px; margin:8px 0 0; } .add { background:var(--add); display:block; } .del { background:var(--del); display:block; }
  .table-wrap { overflow-x:auto; }
  footer { margin-top:40px; color:var(--muted); font-size:12px; }
</style>
</head>
<body>
<main>
  <h1>FixGuard report</h1>
  <div class="meta">Run <code>${esc(data.runId)}</code> · ${esc(data.startedAt)} · mode <b>${esc(data.mode)}</b> · ${esc(data.targetPath)}</div>
  <div class="meta">Languages: ${esc(data.environment.languages.join(', ') || 'none')} · Frameworks: ${esc(data.environment.frameworks.join(', ') || 'none')} · Tools: ${esc(data.toolsUsed.join(', ') || 'none')}</div>

  <div class="cards">
    <div class="card active" data-filter="all"><span>Total</span><b>${data.findings.length}</b></div>
    <div class="card" data-filter="critical"><span class="sev critical">Critical</span><b>${counts.critical}</b></div>
    <div class="card" data-filter="error"><span class="sev error">Error</span><b>${counts.error}</b></div>
    <div class="card" data-filter="warning"><span class="sev warning">Warning</span><b>${counts.warning}</b></div>
    <div class="card" data-filter="info"><span class="sev info">Info</span><b>${counts.info}</b></div>
  </div>

  ${data.warnings.map(w => `<div class="warn">⚠ ${esc(w)}</div>`).join('')}

  <h2>Findings</h2>
  ${data.findings.length === 0 ? '<p>No issues found.</p>' : `
  <div class="table-wrap"><table>
    <thead><tr><th>Severity</th><th>Rule</th><th>Location</th><th>Message</th><th>CWE / OWASP</th></tr></thead>
    <tbody>${rows}</tbody>
  </table></div>`}

  ${patchList('Changes applied' + (data.rolledBack ? ' (rolled back)' : ''), data.patchesApplied)}
  ${patchList('Proposed changes', data.patchesProposed)}
  ${patchList('Rejected changes', data.patchesRejected.map(r => r.patch), i => ` <span class="rec">(${esc(data.patchesRejected[i].reason)})</span>`)}

  ${data.verification ? `<h2>Verification</h2><ul>${data.verification.checks.map(c =>
        `<li>${c.passed ? '✅' : '❌'} <b>${esc(c.name)}</b>: ${esc(c.details || '')}</li>`).join('')}</ul>` : ''}

  ${improvements.length ? `<h2>Suggested improvements</h2><ul>${improvements.map(s => `<li>${esc(s)}</li>`).join('')}</ul>` : ''}

  <footer>Generated by FixGuard v${esc(data.version || VERSION)} · AI involvement: ${data.aiInvolvement ? 'yes (proposals only)' : 'no'}</footer>
</main>
<script>
  document.querySelectorAll('.card').forEach(function (card) {
    card.addEventListener('click', function () {
      var f = card.getAttribute('data-filter');
      document.querySelectorAll('.card').forEach(function (c) { c.classList.toggle('active', c === card); });
      document.querySelectorAll('tbody tr').forEach(function (row) {
        row.style.display = (f === 'all' || row.getAttribute('data-sev') === f) ? '' : 'none';
      });
    });
  });
</script>
</body>
</html>
`;
}

const SEVERITY_ICON: Record<string, string> = { critical: '🔴', error: '🟠', warning: '🟡', info: '🔵' };

function mdCell(text: string): string {
    return text.replace(/\|/g, '\\|').replace(/\r?\n/g, ' ');
}

/**
 * A short markdown summary for pull request comments and CI job summaries:
 * counts, scope, and the most severe findings with file:line.
 */
export function generateSummaryReport(record: RunRecord, maxRows = 25): string {
    const findings = [...record.findings].sort((a, b) =>
        severityRank(b.severity) - severityRank(a.severity) ||
        String(a.file).localeCompare(String(b.file)) || a.line - b.line);
    const counts = countBySeverity(findings);
    const breakdown = (['critical', 'error', 'warning', 'info'] as const)
        .filter(s => counts[s]).map(s => `${counts[s]} ${s}`).join(', ');
    const noun = record.changedScope || record.baselinedCount ? 'new finding' : 'finding';
    const lines = [SUMMARY_MARKER];

    if (findings.length === 0) {
        lines.push(`### ✅ FixGuard: no ${noun}s`);
    } else {
        lines.push(`### 🛡️ FixGuard: ${findings.length} ${noun}${findings.length === 1 ? '' : 's'} (${breakdown})`);
    }

    const scope: string[] = [];
    if (record.changedScope) {
        scope.push(record.changedScope.ref === 'staged'
            ? `${record.changedScope.files} staged file(s)`
            : `${record.changedScope.files} file(s) changed since \`${record.changedScope.ref}\``);
    }
    if (record.baselinedCount) scope.push(`${record.baselinedCount} known finding(s) hidden by the baseline`);
    if (record.suppressedCount) scope.push(`${record.suppressedCount} suppressed`);
    if (record.failOn && record.failOn !== 'none') scope.push(`fails on \`${record.failOn}\` and above`);
    if (scope.length) lines.push('', `_${scope.join(' · ')}_`);

    if (findings.length) {
        lines.push('', '| | File | Rule | Message |', '|---|---|---|---|');
        for (const f of findings.slice(0, maxRows)) {
            lines.push(`| ${SEVERITY_ICON[f.severity] || ''} ${f.severity} | \`${mdCell(String(f.file))}:${f.line}\` | ` +
                `\`${mdCell(f.rule)}\` | ${mdCell(f.message)} |`);
        }
        if (findings.length > maxRows) lines.push('', `…and ${findings.length - maxRows} more. Download the SARIF or run \`fixguard scan\` locally for the full list.`);
    }

    lines.push('', `<sub>FixGuard ${record.version} · run \`${record.runId.slice(0, 8)}\` · ${record.toolsUsed.join(', ') || 'built-in rules'}</sub>`);
    return lines.join('\n') + '\n';
}
