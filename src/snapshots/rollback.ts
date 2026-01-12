/**
 * Rollback Command Handler
 * 
 * Supports exact rollback to pre-run state by run-id
 */

import * as fs from 'fs';
import * as path from 'path';
import { revertToSnapshot } from './snapshot';
import { logger } from '../logging/logger';

export interface RollbackResult {
    success: boolean;
    filesRestored: number;
    reason?: string;
}

export interface RollbackOptions {
    dryRun?: boolean;
}

/**
 * Rollback changes from a specific run
 */
export async function rollback(runId: string, options: RollbackOptions = {}): Promise<RollbackResult> {
    const cwd = process.cwd();
    const snapshotDir = path.join(cwd, '.prooffix', 'snapshots');
    const metadataPath = path.join(snapshotDir, `${runId}.json`);

    // Check if snapshot exists
    if (!fs.existsSync(metadataPath)) {
        return {
            success: false,
            filesRestored: 0,
            reason: `Snapshot not found for run ID: ${runId}`
        };
    }

    try {
        const metadata = JSON.parse(fs.readFileSync(metadataPath, 'utf-8'));
        const patchCount = metadata.patches?.length || 0;

        if (options.dryRun) {
            logger.info('Dry run - would rollback', { runId, patchCount });
            return {
                success: true,
                filesRestored: patchCount,
                reason: 'Dry run - no changes made'
            };
        }

        // Perform the rollback
        await revertToSnapshot(runId);
        logger.logRollback(runId, true);

        return {
            success: true,
            filesRestored: patchCount
        };
    } catch (error) {
        const message = error instanceof Error ? error.message : String(error);
        logger.error('Rollback failed', { runId, error: message });
        return {
            success: false,
            filesRestored: 0,
            reason: message
        };
    }
}

/**
 * List available rollback points
 */
export async function listRollbackPoints(): Promise<Array<{
    runId: string;
    createdAt: string;
    patchCount: number;
}>> {
    const cwd = process.cwd();
    const snapshotDir = path.join(cwd, '.prooffix', 'snapshots');

    if (!fs.existsSync(snapshotDir)) {
        return [];
    }

    const files = fs.readdirSync(snapshotDir).filter(f => f.endsWith('.json'));
    const points = [];

    for (const file of files) {
        try {
            const metadata = JSON.parse(fs.readFileSync(path.join(snapshotDir, file), 'utf-8'));
            points.push({
                runId: metadata.runId,
                createdAt: metadata.createdAt,
                patchCount: metadata.patches?.length || 0
            });
        } catch {
            // Skip invalid files
        }
    }

    return points.sort((a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime());
}
