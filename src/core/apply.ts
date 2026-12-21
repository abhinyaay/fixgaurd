/**
 * Apply proposals saved by a guided-refactor scan.
 *
 * Proposals are regenerated against the current file content (bottom-up per
 * file), so they are only applied if they still make sense. Every change is
 * recorded in a new snapshot and can be rolled back.
 */

import * as path from 'path';
import chalk from 'chalk';
import { ExecutionMode } from '../cli/modes';
import { askPatch, colorizeDiff, isInteractive } from '../cli/prompt';
import { Finding, Patch, getPythonBridge } from '../bridge/bridge';
import { DecisionEngine } from '../decision/decision';
import { logger } from '../logging/logger';
import { applyPatches, createSnapshot } from '../snapshots/snapshot';
import { loadRun } from './run-store';
import { loadConfig } from '../config/config';

export interface ApplyOptions {
    path?: string;
    yes?: boolean;
    dryRun?: boolean;
    python?: string;
}

export interface ApplyResult {
    runId: string | null;
    applied: number;
    skipped: number;
    stale: number;
}

export async function applyProposals(runIdArg: string | undefined, options: ApplyOptions = {}): Promise<ApplyResult> {
    const baseDir = path.resolve(options.path || '.');
    const record = loadRun(baseDir, runIdArg);
    if (!record) {
        throw new Error(runIdArg ? `No run found with ID ${runIdArg} in ${baseDir}` : `No scans found in ${baseDir}`);
    }
    if (record.patchesProposed.length === 0) {
        console.log(chalk.gray(`Run ${record.runId.slice(0, 8)} has no proposed changes.`));
        return { runId: null, applied: 0, skipped: 0, stale: 0 };
    }

    const { config } = loadConfig(record.baseDir);
    const bridge = getPythonBridge(options.python || config.python);
    const decision = new DecisionEngine(ExecutionMode.GUIDED_REFACTOR);
    const interactive = !options.yes && !options.dryRun && isInteractive();
    if (!options.yes && !options.dryRun && !interactive) {
        throw new Error('Not running in an interactive terminal: pass --yes to apply every proposal, or --dry-run to preview.');
    }

    const runId = options.dryRun ? null : logger.startRun(record.baseDir);
    if (runId) await createSnapshot(runId, record.baseDir, `apply ${record.runId}`);

    const result: ApplyResult = { runId, applied: 0, skipped: 0, stale: 0 };
    let applyAll = !!options.yes;

    const proposals = [...record.patchesProposed].sort((a, b) =>
        a.file.localeCompare(b.file) || (b.line || 0) - (a.line || 0));

    try {
        for (const proposal of proposals) {
            const absolute = path.resolve(record.baseDir, proposal.file);
            const original = record.findings.find(f => f.file === proposal.file && f.line === proposal.line && f.rule === proposal.rule);
            const finding: Finding = {
                ...(original || { rule: proposal.rule || '', severity: 'warning', line: proposal.line || 0, message: proposal.description }),
                file: absolute
            };

            const regenerated = await bridge.generateFix({ file: absolute, finding, mode: 'guided-refactor' });
            const patch: Patch | null | undefined = regenerated.success ? regenerated.data : null;
            if (!patch) {
                result.stale++;
                console.log(chalk.gray(`- ${proposal.file}: ${proposal.description} — no longer applicable`));
                continue;
            }
            const verdict = await decision.evaluate(patch, finding);
            if (!verdict.approved) {
                result.skipped++;
                console.log(chalk.gray(`- ${proposal.file}: skipped (${verdict.reason})`));
                continue;
            }

            console.log(chalk.yellow(`\n📝 ${proposal.file}: ${patch.description}`));
            console.log(colorizeDiff(patch.diff));

            if (options.dryRun) {
                result.skipped++;
                continue;
            }
            if (!applyAll) {
                const answer = await askPatch();
                if (answer === 'quit') break;
                if (answer === 'no') { result.skipped++; continue; }
                if (answer === 'all') applyAll = true;
            }
            await applyPatches([patch], runId);
            result.applied++;
            console.log(chalk.green('   ✓ Applied'));
        }
    } finally {
        if (runId) logger.endRun();
    }

    console.log(chalk.blue.bold('\n📋 Apply Summary'));
    console.log(chalk.gray(`   Applied: ${result.applied}, skipped: ${result.skipped}, no longer applicable: ${result.stale}`));
    if (runId && result.applied > 0) {
        console.log(chalk.cyan(`   Undo with: fixguard rollback ${runId.slice(0, 8)}${options.path ? ` --path ${options.path}` : ''}`));
        console.log(chalk.gray('   Tip: run your tests or "fixguard scan" again to verify.'));
    }
    return result;
}
