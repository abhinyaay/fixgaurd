/**
 * Finding post-processing: path normalisation, de-duplication, filtering
 * (config + inline suppression comments) and sorting.
 */

import * as fs from 'fs';
import * as path from 'path';
import { Finding } from '../bridge/bridge';
import { matchesAny } from '../config/config';
import { severityRank } from './severity';

/** Make every finding's file absolute (resolved against `cwd`). */
export function normalizePaths(findings: Finding[], fallbackFile: string, cwd = process.cwd()): Finding[] {
    // Columns are 1-based everywhere; some analyzers report 0 for "whole line"
    return findings.map(f => ({ ...f, file: path.resolve(cwd, f.file || fallbackFile), column: Math.max(1, Number(f.column) || 1) }));
}

export function findingKey(f: Finding): string {
    return `${f.file}|${f.line}|${f.rule}`;
}

/** Remove exact duplicates (same file, line and rule). */
export function dedupeFindings(findings: Finding[]): Finding[] {
    const seen = new Set<string>();
    const result: Finding[] = [];
    for (const f of findings) {
        const key = findingKey(f);
        if (seen.has(key)) continue;
        seen.add(key);
        result.push(f);
    }
    return result;
}

function cweId(f: Finding): string {
    return (String(f.cwe || '').match(/CWE-\d+/) || [''])[0];
}

/**
 * Semgrep often repeats what a built-in rule, Bandit or ESLint already reported.
 * Drop its finding when another tool reports the same CWE on the same line.
 */
export function dropSemgrepOverlaps(findings: Finding[]): Finding[] {
    const others = new Set(findings
        .filter(f => f.tool !== 'semgrep' && cweId(f))
        .map(f => `${f.file}|${f.line}|${cweId(f)}`));
    return findings.filter(f => f.tool !== 'semgrep' || !cweId(f) || !others.has(`${f.file}|${f.line}|${cweId(f)}`));
}

const SUPPRESS_RE = /fixguard-ignore(-next-line)?(?:\s*:\s*([\w@/.,\s-]+))?/;

/**
 * Inline suppression:
 *   code();  // fixguard-ignore
 *   code();  // fixguard-ignore: no-console, eqeqeq
 *   // fixguard-ignore-next-line
 *   code();
 */
export function isSuppressed(finding: Finding, fileLines: string[] | undefined): boolean {
    if (!fileLines || !finding.line) return false;
    const check = (text: string | undefined, nextLineMarker: boolean): boolean => {
        if (!text) return false;
        const match = text.match(SUPPRESS_RE);
        if (!match || !!match[1] !== nextLineMarker) return false;
        if (!match[2]) return true;
        const rules = match[2].split(',').map(r => r.trim()).filter(Boolean);
        return rules.length === 0 || rules.includes(finding.rule);
    };
    return check(fileLines[finding.line - 1], false) || check(fileLines[finding.line - 2], true);
}

export interface FilterOptions {
    baseDir: string;
    ignore: string[];
    disabledRules: string[];
}

export interface FilterResult {
    kept: Finding[];
    suppressed: number;
}

export function filterFindings(findings: Finding[], options: FilterOptions): FilterResult {
    const fileCache = new Map<string, string[] | undefined>();
    const readLines = (file: string) => {
        if (!fileCache.has(file)) {
            try {
                fileCache.set(file, fs.readFileSync(file, 'utf-8').split('\n'));
            } catch {
                fileCache.set(file, undefined);
            }
        }
        return fileCache.get(file);
    };

    let suppressed = 0;
    const kept = findings.filter(f => {
        const file = f.file || '';
        const relative = path.relative(options.baseDir, file);
        const drop =
            options.disabledRules.includes(f.rule) ||
            (options.ignore.length > 0 && !relative.startsWith('..') && matchesAny(relative, options.ignore)) ||
            isSuppressed(f, readLines(file));
        if (drop) suppressed++;
        return !drop;
    });
    return { kept, suppressed };
}

export function sortFindings(findings: Finding[]): Finding[] {
    return [...findings].sort((a, b) =>
        severityRank(b.severity) - severityRank(a.severity) ||
        (a.file || '').localeCompare(b.file || '') ||
        a.line - b.line
    );
}

export function countBySeverity(findings: Finding[]): Record<string, number> {
    const counts: Record<string, number> = { critical: 0, error: 0, warning: 0, info: 0 };
    for (const f of findings) counts[f.severity] = (counts[f.severity] || 0) + 1;
    return counts;
}

export function isSecurityFinding(f: Finding): boolean {
    return !!(f.cwe || f.owasp) || ['security', 'security-hardening', 'dependency'].includes(f.category || '');
}

export function relativeTo(baseDir: string, file: string | undefined): string {
    if (!file) return '';
    const relative = path.relative(baseDir, file);
    return relative.startsWith('..') ? file : relative || path.basename(file);
}
