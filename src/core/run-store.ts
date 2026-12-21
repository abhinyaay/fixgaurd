/**
 * Persisted results of each scan, used by `report`, `history` and `apply`.
 * Stored at `<dir>/.fixguard/runs/<run-id>.json`.
 */

import * as fs from 'fs';
import * as path from 'path';
import { Finding, Patch, ToolStatus } from '../bridge/bridge';
import { Environment } from '../detection/detector';

export interface RejectedPatch {
    patch: Patch;
    reason: string;
}

export interface RunRecord {
    runId: string;
    version: string;
    startedAt: string;
    finishedAt: string;
    durationMs: number;
    mode: string;
    targetPath: string;
    baseDir: string;
    environment: Environment;
    tools?: ToolStatus;
    toolsUsed: string[];
    warnings: string[];
    /** Findings with paths relative to baseDir */
    findings: Finding[];
    suppressedCount: number;
    /** Findings hidden because they are in the baseline */
    baselinedCount?: number;
    /** Set when the scan was limited to changed files */
    changedScope?: { ref: string; files: number };
    patchesApplied: Patch[];
    patchesProposed: Patch[];
    patchesRejected: RejectedPatch[];
    securityHardening: {
        checked: string[];
        applied: string[];
        proposed: string[];
    };
    tests: {
        framework: string;
        run: number;
        passed: number;
        baselineFailed?: number;
        skippedReason?: string;
    };
    verification?: { passed: boolean; checks: Array<{ name: string; passed: boolean; details?: string }> };
    rolledBack: boolean;
    failOn: string;
    exitCode: number;
    aiInvolvement: boolean;
}

export function runsDir(baseDir: string): string {
    return path.join(baseDir, '.fixguard', 'runs');
}

export function saveRun(record: RunRecord): string {
    const dir = runsDir(record.baseDir);
    fs.mkdirSync(dir, { recursive: true });
    const file = path.join(dir, `${record.runId}.json`);
    fs.writeFileSync(file, JSON.stringify(record, null, 2));
    return file;
}

export function listRuns(baseDir: string): RunRecord[] {
    const dir = runsDir(baseDir);
    if (!fs.existsSync(dir)) return [];
    const runs: RunRecord[] = [];
    for (const file of fs.readdirSync(dir).filter(f => f.endsWith('.json'))) {
        try {
            runs.push(JSON.parse(fs.readFileSync(path.join(dir, file), 'utf-8')));
        } catch {
            // ignore corrupt files
        }
    }
    return runs.sort((a, b) => new Date(b.startedAt).getTime() - new Date(a.startedAt).getTime());
}

/** Load a run by id, unique id prefix, or the latest run when no id is given. */
export function loadRun(baseDir: string, runId?: string): RunRecord | null {
    if (!runId || runId === 'latest' || runId === 'last') {
        return listRuns(baseDir)[0] || null;
    }
    const exact = path.join(runsDir(baseDir), `${runId}.json`);
    if (fs.existsSync(exact)) return JSON.parse(fs.readFileSync(exact, 'utf-8'));
    const matches = listRuns(baseDir).filter(r => r.runId.startsWith(runId));
    return matches.length === 1 ? matches[0] : null;
}
