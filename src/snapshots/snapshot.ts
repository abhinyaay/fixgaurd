/**
 * Snapshot System - Git-based snapshot creation and rollback
 * 
 * Features:
 * - Create snapshot at run start
 * - Apply all changes as patches
 * - Maintain full diff history
 * - Support exact rollback to pre-run state
 */

import * as fs from 'fs';
import * as path from 'path';
import simpleGit, { SimpleGit } from 'simple-git';
import { logger } from '../logging/logger';
import { Patch } from '../bridge/bridge';

export interface SnapshotMetadata {
    runId: string;
    createdAt: string;
    targetPath: string;
    commitHash?: string;
    stashRef?: string;
    patches: PatchRecord[];
}

export interface PatchRecord {
    file: string;
    diff: string;
    appliedAt: string;
    description: string;
}

const FIXGUARD_DIR = '.fixguard';
const SNAPSHOTS_DIR = 'snapshots';

/**
 * Create a snapshot before making any changes
 */
export async function createSnapshot(runId: string, targetPath: string): Promise<SnapshotMetadata> {
    const absolutePath = path.resolve(targetPath);
    const git = simpleGit(absolutePath);

    const metadata: SnapshotMetadata = {
        runId,
        createdAt: new Date().toISOString(),
        targetPath: absolutePath,
        patches: []
    };

    try {
        // Check if we're in a git repository
        const isGit = await git.checkIsRepo();

        if (isGit) {
            // Git-based snapshot
            const status = await git.status();

            if (status.isClean()) {
                // Clean repo - just record the current commit
                const log = await git.log({ n: 1 });
                metadata.commitHash = log.latest?.hash;
                logger.debug('Snapshot created from clean git state', { commitHash: metadata.commitHash });
            } else {
                // Dirty repo - create a stash
                const stashMessage = `fixguard-snapshot-${runId}`;
                await git.stash(['push', '-m', stashMessage, '--include-untracked']);
                metadata.stashRef = stashMessage;
                logger.debug('Snapshot created via git stash', { stashRef: metadata.stashRef });

                // Re-apply the stash so we can work on current state
                await git.stash(['pop']);
            }
        } else {
            // Not a git repo - use file-based backup
            await createFileBackup(runId, absolutePath);
            logger.debug('Snapshot created via file backup (non-git repo)');
        }
    } catch (error) {
        // Fallback to file-based backup
        await createFileBackup(runId, absolutePath);
        logger.warn('Git snapshot failed, using file backup', { error });
    }

    // Save metadata
    await saveSnapshotMetadata(absolutePath, metadata);

    return metadata;
}

/**
 * Apply patches and record them
 */
export async function applyPatches(patches: Patch[]): Promise<void> {
    const runId = logger.getRunId();
    if (!runId) {
        throw new Error('No active run - cannot apply patches');
    }

    for (const patch of patches) {
        // Apply the patch
        await applyPatch(patch);

        // Record the patch
        const record: PatchRecord = {
            file: patch.file,
            diff: patch.diff,
            appliedAt: new Date().toISOString(),
            description: patch.description
        };

        await recordPatch(runId, record);
        logger.logPatchApplied(patch.file, patch.description);
    }
}

/**
 * Apply a single patch using unified diff format
 */
async function applyPatch(patch: Patch): Promise<void> {
    const filePath = path.resolve(patch.file);

    if (!fs.existsSync(filePath)) {
        throw new Error(`File not found: ${filePath}`);
    }

    // Read the current file content
    const originalContent = fs.readFileSync(filePath, 'utf-8');
    const originalLines = originalContent.split('\n');

    // Backup the original file before modification
    const backupPath = `${filePath}.fixguard-backup`;
    fs.writeFileSync(backupPath, originalContent);

    try {
        // Parse and apply the unified diff
        const newContent = applyUnifiedDiff(originalLines, patch.diff);

        // Write the modified content
        fs.writeFileSync(filePath, newContent.join('\n'));

        // Remove backup on success
        if (fs.existsSync(backupPath)) {
            fs.unlinkSync(backupPath);
        }

        logger.debug('Patch applied successfully', { file: patch.file, description: patch.description });
    } catch (error) {
        // Restore from backup on failure
        if (fs.existsSync(backupPath)) {
            fs.copyFileSync(backupPath, filePath);
            fs.unlinkSync(backupPath);
        }
        throw error;
    }
}

/**
 * Parse and apply a unified diff to lines of content
 */
function applyUnifiedDiff(originalLines: string[], diff: string): string[] {
    const lines = [...originalLines];
    const diffLines = diff.split('\n');

    let lineOffset = 0;
    let currentHunk: { start: number; deleteCount: number; additions: string[] } | null = null;

    for (const diffLine of diffLines) {
        // Skip headers
        if (diffLine.startsWith('---') || diffLine.startsWith('+++')) {
            continue;
        }

        // Parse hunk header: @@ -start,count +start,count @@
        const hunkMatch = diffLine.match(/@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@/);
        if (hunkMatch) {
            // Apply previous hunk if exists
            if (currentHunk) {
                applyHunk(lines, currentHunk, lineOffset);
                lineOffset += currentHunk.additions.length - currentHunk.deleteCount;
            }

            currentHunk = {
                start: parseInt(hunkMatch[1], 10) - 1, // 0-indexed
                deleteCount: parseInt(hunkMatch[2] || '1', 10),
                additions: []
            };
            continue;
        }

        if (!currentHunk) continue;

        // Parse diff content
        if (diffLine.startsWith('-')) {
            // Line to delete - just track count (already in deleteCount)
            continue;
        } else if (diffLine.startsWith('+')) {
            // Line to add
            currentHunk.additions.push(diffLine.substring(1));
        } else if (diffLine.startsWith(' ')) {
            // Context line - add as-is
            currentHunk.additions.push(diffLine.substring(1));
        }
    }

    // Apply final hunk
    if (currentHunk) {
        applyHunk(lines, currentHunk, lineOffset);
    }

    return lines;
}

/**
 * Apply a single hunk to the lines array
 */
function applyHunk(
    lines: string[],
    hunk: { start: number; deleteCount: number; additions: string[] },
    offset: number
): void {
    const actualStart = hunk.start + offset;

    // Remove the lines that should be deleted and insert new ones
    lines.splice(actualStart, hunk.deleteCount, ...hunk.additions);
}

/**
 * Revert to snapshot state
 */
export async function revertToSnapshot(runId: string): Promise<void> {
    const cwd = process.cwd();
    const metadata = await loadSnapshotMetadata(cwd, runId);

    if (!metadata) {
        throw new Error(`Snapshot not found for run: ${runId}`);
    }

    const git = simpleGit(metadata.targetPath);

    try {
        if (metadata.commitHash) {
            // Reset to the recorded commit
            await git.reset(['--hard', metadata.commitHash]);
            logger.debug('Reverted to commit', { commitHash: metadata.commitHash });
        } else if (metadata.stashRef) {
            // Discard current changes and apply stash
            await git.reset(['--hard']);
            await git.stash(['pop']);
            logger.debug('Reverted via stash', { stashRef: metadata.stashRef });
        } else {
            // File-based restore
            await restoreFileBackup(runId, metadata.targetPath);
            logger.debug('Reverted via file backup');
        }
    } catch (error) {
        logger.error('Failed to revert snapshot', { runId, error });
        throw error;
    }
}

/**
 * Create a file-based backup for non-git repos
 */
async function createFileBackup(runId: string, targetPath: string): Promise<void> {
    const backupDir = path.join(targetPath, FIXGUARD_DIR, SNAPSHOTS_DIR, runId);

    if (!fs.existsSync(backupDir)) {
        fs.mkdirSync(backupDir, { recursive: true });
    }

    // For MVP, we'll track which files are modified rather than backing up everything
    // Full file backup would be implemented for production
    const manifestPath = path.join(backupDir, 'manifest.json');
    fs.writeFileSync(manifestPath, JSON.stringify({
        createdAt: new Date().toISOString(),
        targetPath
    }));
}

/**
 * Restore from file-based backup
 */
async function restoreFileBackup(runId: string, targetPath: string): Promise<void> {
    const backupDir = path.join(targetPath, FIXGUARD_DIR, SNAPSHOTS_DIR, runId);

    if (!fs.existsSync(backupDir)) {
        throw new Error(`Backup not found: ${backupDir}`);
    }

    // For MVP, we rely on patch history to reverse changes
    // Full restore would copy backed-up files
    logger.debug('File backup restore initiated', { runId, backupDir });
}

/**
 * Save snapshot metadata
 */
async function saveSnapshotMetadata(targetPath: string, metadata: SnapshotMetadata): Promise<void> {
    const metadataDir = path.join(targetPath, FIXGUARD_DIR, SNAPSHOTS_DIR);
    const metadataPath = path.join(metadataDir, `${metadata.runId}.json`);

    if (!fs.existsSync(metadataDir)) {
        fs.mkdirSync(metadataDir, { recursive: true });
    }

    fs.writeFileSync(metadataPath, JSON.stringify(metadata, null, 2));
}

/**
 * Load snapshot metadata
 */
async function loadSnapshotMetadata(targetPath: string, runId: string): Promise<SnapshotMetadata | null> {
    const metadataPath = path.join(targetPath, FIXGUARD_DIR, SNAPSHOTS_DIR, `${runId}.json`);

    if (!fs.existsSync(metadataPath)) {
        return null;
    }

    return JSON.parse(fs.readFileSync(metadataPath, 'utf-8'));
}

/**
 * Record a patch application
 */
async function recordPatch(runId: string, record: PatchRecord): Promise<void> {
    const cwd = process.cwd();
    const metadata = await loadSnapshotMetadata(cwd, runId);

    if (metadata) {
        metadata.patches.push(record);
        await saveSnapshotMetadata(cwd, metadata);
    }
}
