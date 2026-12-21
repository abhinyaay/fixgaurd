/**
 * Baselines: record the findings a project already has so that later scans
 * (and CI) only report new ones. Findings are matched by file, rule and the
 * text of the offending line, so they survive code moving up or down.
 *
 * The file is meant to be committed: `.fixguard-baseline.json`.
 */

import { createHash } from 'crypto';
import * as fs from 'fs';
import * as path from 'path';
import { Finding } from '../bridge/bridge';
import { relativeTo } from './findings';
import { VERSION } from '../version';

export const BASELINE_FILENAME = '.fixguard-baseline.json';

export interface BaselineEntry {
    fingerprint: string;
    file: string;
    rule: string;
    line: number;
    message: string;
}

export interface BaselineFile {
    version: 1;
    createdAt: string;
    createdWith: string;
    findings: BaselineEntry[];
}

function lineText(file: string, line: number, cache: Map<string, string[]>): string {
    if (!cache.has(file)) {
        let content: string[] = [];
        try {
            content = fs.readFileSync(file, 'utf-8').split(/\r?\n/);
        } catch {
            // deleted or unreadable: fall back to the message only
        }
        cache.set(file, content);
    }
    return (cache.get(file)?.[line - 1] || '').trim().replace(/\s+/g, ' ');
}

export function fingerprint(finding: Finding, baseDir: string, cache = new Map<string, string[]>()): string {
    const file = path.resolve(baseDir, finding.file || '');
    const parts = [relativeTo(baseDir, file), finding.rule, lineText(file, finding.line, cache) || finding.message];
    return createHash('sha256').update(parts.join('\u0000')).digest('hex').slice(0, 32);
}

export function createBaseline(findings: Finding[], baseDir: string): BaselineFile {
    const cache = new Map<string, string[]>();
    return {
        version: 1,
        createdAt: new Date().toISOString(),
        createdWith: `fixguard ${VERSION}`,
        findings: findings.map(f => ({
            fingerprint: fingerprint(f, baseDir, cache),
            file: relativeTo(baseDir, f.file),
            rule: f.rule,
            line: f.line,
            message: f.message
        }))
    };
}

export function writeBaseline(file: string, baseline: BaselineFile): void {
    fs.writeFileSync(file, JSON.stringify(baseline, null, 2) + '\n');
}

export function readBaseline(file: string): BaselineFile {
    let data: BaselineFile;
    try {
        data = JSON.parse(fs.readFileSync(file, 'utf-8'));
    } catch (error) {
        throw new Error(`Cannot read baseline ${file}: ${error instanceof Error ? error.message : error}`);
    }
    if (!data || !Array.isArray(data.findings)) throw new Error(`Not a FixGuard baseline: ${file}`);
    return data;
}

/**
 * Split findings into new ones and ones already in the baseline. Each
 * baseline entry hides at most one finding, so a second copy of a known
 * problem still shows up.
 */
export function applyBaseline(findings: Finding[], baseline: BaselineFile, baseDir: string): { fresh: Finding[]; known: Finding[] } {
    const remaining = new Map<string, number>();
    for (const entry of baseline.findings) remaining.set(entry.fingerprint, (remaining.get(entry.fingerprint) || 0) + 1);
    const cache = new Map<string, string[]>();
    const fresh: Finding[] = [];
    const known: Finding[] = [];
    for (const finding of findings) {
        const key = fingerprint(finding, baseDir, cache);
        const left = remaining.get(key) || 0;
        if (left > 0) {
            remaining.set(key, left - 1);
            known.push(finding);
        } else {
            fresh.push(finding);
        }
    }
    return { fresh, known };
}
