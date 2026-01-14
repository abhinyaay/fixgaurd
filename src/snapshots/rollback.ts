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
    // Search for snapshot in multiple locations
    const searchPaths = [
        process.cwd(),
        path.join(process.cwd(), '.fixguard', 'snapshots')
    ];

    // Also check log files to find the target path
    const logPath = path.join(process.cwd(), '.fixguard', 'logs', `${runId}.json`);
    if (fs.existsSync(logPath)) {
        try {
            const logData = JSON.parse(fs.readFileSync(logPath, 'utf-8'));
            const snapshotEntry = logData.find((e: Record<string, unknown>) =>
                e.action === 'Snapshot created' && e.details
            );
            if (snapshotEntry?.details?.targetPath) {
                searchPaths.unshift(snapshotEntry.details.targetPath);
            }
        } catch {
            // Ignore parse errors
        }
    }

    let metadataPath: string | null = null;
    let snapshotDir: string | null = null;

    for (const basePath of searchPaths) {
        const possibleDir = basePath.endsWith('snapshots')
            ? basePath
            : path.join(basePath, '.fixguard', 'snapshots');
        const possiblePath = path.join(possibleDir, `${runId}.json`);

        if (fs.existsSync(possiblePath)) {
            metadataPath = possiblePath;
            snapshotDir = possibleDir;
            break;
        }
    }

    // Check if snapshot exists
    if (!metadataPath || !snapshotDir) {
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
            logger.info('Dry run - would rollback', { runId, patchCount, targetPath: metadata.targetPath });
            return {
                success: true,
                filesRestored: patchCount,
                reason: 'Dry run - no changes made'
            };
        }

        // Perform the rollback using the stored target path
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
    const snapshotDir = path.join(cwd, '.fixguard', 'snapshots');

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
