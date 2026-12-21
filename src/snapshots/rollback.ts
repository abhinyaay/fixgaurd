/**
 * Rollback Command Handler
 *
 * Restores the exact pre-run content of every file a run modified.
 */

import * as path from 'path';
import { SnapshotMetadata, findConflicts, listSnapshots, loadSnapshotMetadata, revertToSnapshot } from './snapshot';
import { logger } from '../logging/logger';

export interface RollbackResult {
    success: boolean;
    filesRestored: number;
    files: string[];
    runId?: string;
    reason?: string;
}

export interface RollbackOptions {
    dryRun?: boolean;
    /** Directory that was scanned (defaults to the current directory) */
    path?: string;
    /** Overwrite files that were edited after the run */
    force?: boolean;
}

/**
 * Find a snapshot by run id (or "latest"), looking in the given directory
 * and the current working directory.
 */
export function findSnapshot(runId: string, searchPath?: string): SnapshotMetadata | null {
    const dirs = Array.from(new Set([searchPath ? path.resolve(searchPath) : null, process.cwd()].filter((d): d is string => !!d)));

    for (const dir of dirs) {
        if (runId === 'latest' || runId === 'last') {
            const candidate = listSnapshots(dir).find(s => s.files.length > 0 && !s.rolledBackAt);
            if (candidate) return candidate;
            continue;
        }
        const exact = loadSnapshotMetadata(dir, runId);
        if (exact) return exact;
        // Allow a unique prefix of the run id, like git short hashes
        const matches = listSnapshots(dir).filter(s => s.runId.startsWith(runId));
        if (matches.length === 1) return matches[0];
    }
    return null;
}

/**
 * Rollback changes from a specific run
 */
export async function rollback(runId: string, options: RollbackOptions = {}): Promise<RollbackResult> {
    const metadata = findSnapshot(runId, options.path);
    if (!metadata) {
        return {
            success: false,
            filesRestored: 0,
            files: [],
            reason: runId === 'latest' || runId === 'last'
                ? 'No run with changes to roll back was found'
                : `Snapshot not found for run ID: ${runId}`
        };
    }

    const files = metadata.files.map(f => f.path);

    if (options.dryRun) {
        const conflicts = findConflicts(metadata);
        logger.info('Dry run - would rollback', { runId: metadata.runId, files });
        return {
            success: true,
            runId: metadata.runId,
            filesRestored: files.length,
            files,
            reason: conflicts.length ? `Edited since the run (needs --force): ${conflicts.join(', ')}` : undefined
        };
    }

    try {
        const result = await revertToSnapshot(metadata.runId, metadata.targetPath, { force: options.force });
        logger.logRollback(metadata.runId, true);
        const touched = [...result.restored, ...result.deleted];
        return { success: true, runId: metadata.runId, filesRestored: touched.length, files: touched };
    } catch (error) {
        const message = error instanceof Error ? error.message : String(error);
        logger.error('Rollback failed', { runId: metadata.runId, error: message });
        return { success: false, runId: metadata.runId, filesRestored: 0, files: [], reason: message };
    }
}

/**
 * List available rollback points
 */
export async function listRollbackPoints(baseDir: string = process.cwd()): Promise<Array<{
    runId: string;
    createdAt: string;
    command?: string;
    patchCount: number;
    fileCount: number;
    rolledBack: boolean;
}>> {
    return listSnapshots(baseDir).map(s => ({
        runId: s.runId,
        createdAt: s.createdAt,
        command: s.command,
        patchCount: s.patches.length,
        fileCount: s.files.length,
        rolledBack: !!s.rolledBackAt
    }));
}
