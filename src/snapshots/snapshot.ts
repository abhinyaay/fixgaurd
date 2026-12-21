/**
 * Snapshot System - exact, file-level backups and rollback
 *
 * Before FixGuard modifies a file it copies the original into
 * `.fixguard/snapshots/<run-id>/files/`. Rollback restores exactly those
 * files (and deletes files the run created), so it never touches unrelated
 * work - unlike `git reset --hard`, which would discard every uncommitted
 * change in the repository.
 *
 * If a file was edited again after the run, rollback refuses to overwrite it
 * unless forced.
 */

import * as crypto from 'crypto';
import * as fs from 'fs';
import * as path from 'path';
import { execFileSync } from 'child_process';
import { logger } from '../logging/logger';
import { Patch } from '../bridge/bridge';

export interface FileRecord {
    /** Path relative to the snapshot's targetPath */
    path: string;
    /** Whether the file existed before the run */
    existed: boolean;
    /** sha256 of the original content ('' if it did not exist) */
    originalHash: string;
    /** sha256 of the content FixGuard last wrote */
    currentHash: string;
}

export interface PatchRecord {
    file: string;
    diff: string;
    appliedAt: string;
    description: string;
}

export interface SnapshotMetadata {
    runId: string;
    createdAt: string;
    /** Directory that contains the .fixguard folder */
    targetPath: string;
    command?: string;
    commitHash?: string;
    branch?: string;
    files: FileRecord[];
    patches: PatchRecord[];
    rolledBackAt?: string;
}

export class StalePatchError extends Error {
    constructor(file: string) {
        super(`File changed since the fix was generated, refusing to apply: ${file}`);
        this.name = 'StalePatchError';
    }
}

export const FIXGUARD_DIR = '.fixguard';
const SNAPSHOTS_DIR = 'snapshots';

const activeSnapshots = new Map<string, string>();

export function sha256(text: string): string {
    return crypto.createHash('sha256').update(text, 'utf8').digest('hex');
}

function fileHash(filePath: string): string {
    return fs.existsSync(filePath) ? sha256(fs.readFileSync(filePath, 'utf-8')) : '';
}

export function snapshotsDir(baseDir: string): string {
    return path.join(baseDir, FIXGUARD_DIR, SNAPSHOTS_DIR);
}

/** Directory that owns the .fixguard folder for a scan target (file or directory). */
export function baseDirFor(targetPath: string): string {
    const absolute = path.resolve(targetPath);
    return fs.existsSync(absolute) && fs.statSync(absolute).isFile() ? path.dirname(absolute) : absolute;
}

function gitOutput(cwd: string, args: string[]): string | undefined {
    try {
        const out = execFileSync('git', args, { cwd, encoding: 'utf-8', stdio: ['ignore', 'pipe', 'ignore'], timeout: 10000 }).trim();
        return out || undefined;
    } catch {
        return undefined; // not a git repo, no commits yet, or git missing
    }
}

/**
 * Create a snapshot before making any changes
 */
export async function createSnapshot(runId: string, targetPath: string, command?: string): Promise<SnapshotMetadata> {
    const baseDir = baseDirFor(targetPath);

    const metadata: SnapshotMetadata = {
        runId,
        createdAt: new Date().toISOString(),
        targetPath: baseDir,
        command,
        files: [],
        patches: []
    };

    // Record git position for reference only - rollback never uses git.
    metadata.commitHash = gitOutput(baseDir, ['rev-parse', 'HEAD']);
    metadata.branch = gitOutput(baseDir, ['rev-parse', '--abbrev-ref', 'HEAD']);

    saveSnapshotMetadata(baseDir, metadata);
    activeSnapshots.set(runId, baseDir);
    return metadata;
}

/**
 * Write new content to a file, backing up the original the first time the
 * run touches it. All modifications made by FixGuard go through here.
 */
export function writeFileWithBackup(runId: string, filePath: string, content: string): void {
    const baseDir = activeSnapshots.get(runId);
    if (!baseDir) throw new Error(`No snapshot for run ${runId}`);
    const metadata = loadSnapshotMetadata(baseDir, runId);
    if (!metadata) throw new Error(`Snapshot metadata missing for run ${runId}`);

    const absolute = path.resolve(filePath);
    const relative = path.relative(baseDir, absolute);
    if (relative.startsWith('..') || path.isAbsolute(relative)) {
        throw new Error(`Refusing to modify a file outside the scanned directory: ${absolute}`);
    }

    let record = metadata.files.find(f => f.path === relative);
    if (!record) {
        const existed = fs.existsSync(absolute);
        if (existed) {
            const backup = path.join(snapshotsDir(baseDir), runId, 'files', relative);
            fs.mkdirSync(path.dirname(backup), { recursive: true });
            fs.copyFileSync(absolute, backup);
        }
        record = { path: relative, existed, originalHash: fileHash(absolute), currentHash: '' };
        metadata.files.push(record);
    }

    fs.mkdirSync(path.dirname(absolute), { recursive: true });
    fs.writeFileSync(absolute, content);
    record.currentHash = sha256(content);
    saveSnapshotMetadata(baseDir, metadata);
}

/**
 * Apply patches and record them in the active run's snapshot
 */
export async function applyPatches(patches: Patch[], runId: string | null = logger.getRunId()): Promise<void> {
    if (!runId) {
        throw new Error('No active run - cannot apply patches');
    }

    for (const patch of patches) {
        const filePath = path.resolve(patch.file);
        if (!fs.existsSync(filePath)) {
            throw new Error(`File not found: ${filePath}`);
        }
        const original = fs.readFileSync(filePath, 'utf-8');
        const updated = applyPatchToContent(original, patch);
        writeFileWithBackup(runId, filePath, updated);
        recordPatch(runId, {
            file: patch.file,
            diff: patch.diff,
            appliedAt: new Date().toISOString(),
            description: patch.description
        });
        logger.logPatchApplied(patch.file, patch.description);
    }
}

/**
 * Compute the patched content. Patches that carry full content are checked
 * against the hash of the content they were generated from.
 */
export function applyPatchToContent(content: string, patch: Patch): string {
    if (typeof patch.newContent === 'string' && patch.originalHash) {
        if (sha256(content) !== patch.originalHash) {
            throw new StalePatchError(patch.file);
        }
        return patch.newContent;
    }
    return applyUnifiedDiff(content, patch.diff);
}

function splitLinesKeepEnds(text: string): string[] {
    const lines: string[] = [];
    let start = 0;
    while (start < text.length) {
        const end = text.indexOf('\n', start);
        if (end === -1) {
            lines.push(text.slice(start));
            break;
        }
        lines.push(text.slice(start, end + 1));
        start = end + 1;
    }
    return lines;
}

interface Hunk {
    oldStart: number;
    oldCount: number;
    ops: Array<{ op: ' ' | '-' | '+'; text: string }>;
}

function parseUnifiedDiff(diff: string): Hunk[] {
    const hunks: Hunk[] = [];
    let current: Hunk | null = null;
    const diffLines = diff.split('\n');
    // A trailing newline in the diff produces one empty element at the end
    if (diffLines.length && diffLines[diffLines.length - 1] === '') diffLines.pop();

    for (const line of diffLines) {
        const header = line.match(/^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@/);
        if (header) {
            current = {
                oldStart: parseInt(header[1], 10),
                oldCount: header[2] === undefined ? 1 : parseInt(header[2], 10),
                ops: []
            };
            hunks.push(current);
            continue;
        }
        if (!current) continue; // file headers (---/+++, diff --git, index ...)
        if (line.startsWith('\\')) {
            // "\ No newline at end of file" applies to the previous line
            const last = current.ops[current.ops.length - 1];
            if (last && last.text.endsWith('\n')) last.text = last.text.slice(0, -1);
            continue;
        }
        const op = line[0];
        if (op === ' ' || op === '-' || op === '+') {
            current.ops.push({ op, text: line.slice(1) + '\n' });
        } else if (line === '') {
            // Some tools drop the leading space on empty context lines
            current.ops.push({ op: ' ', text: '\n' });
        }
    }
    return hunks;
}

/**
 * Apply a unified diff to text. Every context and removed line is verified,
 * so a diff that does not match the file throws instead of corrupting it.
 */
export function applyUnifiedDiff(content: string, diff: string): string {
    const oldLines = splitLinesKeepEnds(content);
    const hunks = parseUnifiedDiff(diff);
    if (hunks.length === 0) {
        throw new Error('Diff contains no hunks');
    }

    const result: string[] = [];
    let cursor = 0;

    for (const hunk of hunks) {
        const start = hunk.oldCount === 0 ? hunk.oldStart : hunk.oldStart - 1;
        if (start < cursor || start > oldLines.length) {
            throw new Error(`Hunk at line ${hunk.oldStart} is out of range`);
        }
        result.push(...oldLines.slice(cursor, start));
        let position = start;

        for (const { op, text } of hunk.ops) {
            if (op === '+') {
                result.push(text);
                continue;
            }
            const actual = oldLines[position];
            if (actual === undefined || stripEol(actual) !== stripEol(text)) {
                throw new Error(`Diff does not apply at line ${position + 1}: expected "${stripEol(text)}"`);
            }
            if (op === ' ') result.push(actual);
            position++;
        }
        cursor = position;
    }

    result.push(...oldLines.slice(cursor));
    return result.join('');
}

function stripEol(line: string): string {
    return line.replace(/\r?\n$/, '');
}

export interface RevertResult {
    restored: string[];
    deleted: string[];
}

/**
 * Revert every file a run modified to its pre-run content.
 */
export async function revertToSnapshot(
    runId: string,
    baseDir: string = activeSnapshots.get(runId) || process.cwd(),
    options: { force?: boolean } = {}
): Promise<RevertResult> {
    const metadata = loadSnapshotMetadata(baseDir, runId);
    if (!metadata) {
        throw new Error(`Snapshot not found for run: ${runId}`);
    }

    const conflicts = findConflicts(metadata);
    if (conflicts.length > 0 && !options.force) {
        throw new Error(
            `These files were changed after the run and would lose those edits: ${conflicts.join(', ')}. ` +
            'Re-run with --force to restore them anyway.'
        );
    }

    const result: RevertResult = { restored: [], deleted: [] };
    for (const record of metadata.files) {
        const absolute = path.join(metadata.targetPath, record.path);
        if (record.existed) {
            const backup = path.join(snapshotsDir(metadata.targetPath), runId, 'files', record.path);
            if (!fs.existsSync(backup)) {
                throw new Error(`Backup missing for ${record.path}`);
            }
            fs.mkdirSync(path.dirname(absolute), { recursive: true });
            fs.copyFileSync(backup, absolute);
            result.restored.push(record.path);
        } else if (fs.existsSync(absolute)) {
            fs.unlinkSync(absolute);
            result.deleted.push(record.path);
        }
    }

    metadata.rolledBackAt = new Date().toISOString();
    saveSnapshotMetadata(metadata.targetPath, metadata);
    logger.debug('Reverted snapshot', { runId, ...result });
    return result;
}

/** Files whose content changed after FixGuard last wrote them. */
export function findConflicts(metadata: SnapshotMetadata): string[] {
    return metadata.files
        .filter(record => record.currentHash && fileHash(path.join(metadata.targetPath, record.path)) !== record.currentHash)
        .map(record => record.path);
}

export function saveSnapshotMetadata(baseDir: string, metadata: SnapshotMetadata): void {
    const dir = snapshotsDir(baseDir);
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(path.join(dir, `${metadata.runId}.json`), JSON.stringify(metadata, null, 2));
}

export function loadSnapshotMetadata(baseDir: string, runId: string): SnapshotMetadata | null {
    const metadataPath = path.join(snapshotsDir(baseDir), `${runId}.json`);
    if (!fs.existsSync(metadataPath)) {
        return null;
    }
    const metadata = JSON.parse(fs.readFileSync(metadataPath, 'utf-8')) as SnapshotMetadata;
    metadata.files = metadata.files || [];
    metadata.patches = metadata.patches || [];
    return metadata;
}

/** All snapshots in a directory, newest first. */
export function listSnapshots(baseDir: string): SnapshotMetadata[] {
    const dir = snapshotsDir(baseDir);
    if (!fs.existsSync(dir)) return [];
    const snapshots: SnapshotMetadata[] = [];
    for (const file of fs.readdirSync(dir).filter(f => f.endsWith('.json'))) {
        try {
            const metadata = loadSnapshotMetadata(baseDir, file.replace(/\.json$/, ''));
            if (metadata) snapshots.push(metadata);
        } catch {
            // Skip invalid files
        }
    }
    return snapshots.sort((a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime());
}

function recordPatch(runId: string, record: PatchRecord): void {
    const baseDir = activeSnapshots.get(runId);
    if (!baseDir) return;
    const metadata = loadSnapshotMetadata(baseDir, runId);
    if (metadata) {
        metadata.patches.push(record);
        saveSnapshotMetadata(baseDir, metadata);
    }
}

/** Register an existing snapshot as active (used by `apply`). */
export function activateSnapshot(runId: string, baseDir: string): void {
    activeSnapshots.set(runId, baseDir);
}
