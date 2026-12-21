import * as fs from 'fs';
import * as path from 'path';
import {
    applyPatchToContent,
    applyPatches,
    applyUnifiedDiff,
    createSnapshot,
    revertToSnapshot,
    sha256,
    StalePatchError,
    writeFileWithBackup
} from '../src/snapshots/snapshot';
import { findSnapshot, rollback } from '../src/snapshots/rollback';
import { cleanup, tempProject } from './helpers';

describe('applyUnifiedDiff', () => {
    const original = 'a\nb\nc\nd\n';

    it('applies a simple replacement', () => {
        const diff = '--- a/f\n+++ b/f\n@@ -1,4 +1,4 @@\n a\n-b\n+B\n c\n d\n';
        expect(applyUnifiedDiff(original, diff)).toBe('a\nB\nc\nd\n');
    });

    it('applies multiple hunks, insertions and deletions', () => {
        const text = Array.from({ length: 20 }, (_, i) => `line${i + 1}`).join('\n') + '\n';
        const diff = [
            '--- a/f', '+++ b/f',
            '@@ -1,3 +1,4 @@', ' line1', '+inserted', ' line2', ' line3',
            '@@ -18,3 +19,2 @@', ' line18', '-line19', ' line20', ''
        ].join('\n');
        const result = applyUnifiedDiff(text, diff).split('\n');
        expect(result[1]).toBe('inserted');
        expect(result).not.toContain('line19');
        expect(result[result.length - 2]).toBe('line20');
    });

    it('handles "No newline at end of file" markers', () => {
        const diff = '--- a/f\n+++ b/f\n@@ -1,2 +1,2 @@\n a\n-b\n\\ No newline at end of file\n+b\n';
        expect(applyUnifiedDiff('a\nb', diff)).toBe('a\nb\n');
    });

    it('refuses a diff whose context does not match', () => {
        const diff = '--- a/f\n+++ b/f\n@@ -1,2 +1,2 @@\n x\n-b\n+B\n';
        expect(() => applyUnifiedDiff(original, diff)).toThrow(/does not apply/);
    });

    it('refuses an empty diff', () => {
        expect(() => applyUnifiedDiff(original, '')).toThrow(/no hunks/);
    });
});

describe('applyPatchToContent', () => {
    it('uses full content when the hash matches', () => {
        const patch = { file: 'f', diff: '', confidence: 1, description: '', originalHash: sha256('old\n'), newContent: 'new\n' };
        expect(applyPatchToContent('old\n', patch)).toBe('new\n');
    });

    it('rejects a stale patch', () => {
        const patch = { file: 'f', diff: '', confidence: 1, description: '', originalHash: sha256('old\n'), newContent: 'new\n' };
        expect(() => applyPatchToContent('edited\n', patch)).toThrow(StalePatchError);
    });
});

describe('snapshots and rollback', () => {
    let dir: string;
    beforeEach(() => {
        dir = tempProject({ 'a.js': 'var x = 1\n', 'keep.js': 'untouched\n' });
    });
    afterEach(() => cleanup(dir));

    it('backs up modified files and restores them exactly', async () => {
        await createSnapshot('run-1', dir);
        const file = path.join(dir, 'a.js');
        await applyPatches([{
            file, confidence: 1, description: 'let',
            diff: '--- a/a.js\n+++ b/a.js\n@@ -1 +1 @@\n-var x = 1\n+let x = 1\n'
        }], 'run-1');
        writeFileWithBackup('run-1', path.join(dir, 'new.js'), 'created\n');
        // Unrelated uncommitted work must survive a rollback
        fs.writeFileSync(path.join(dir, 'keep.js'), 'user work\n');

        expect(fs.readFileSync(file, 'utf-8')).toBe('let x = 1\n');
        const result = await revertToSnapshot('run-1', dir);
        expect(result.restored).toEqual(['a.js']);
        expect(result.deleted).toEqual(['new.js']);
        expect(fs.readFileSync(file, 'utf-8')).toBe('var x = 1\n');
        expect(fs.existsSync(path.join(dir, 'new.js'))).toBe(false);
        expect(fs.readFileSync(path.join(dir, 'keep.js'), 'utf-8')).toBe('user work\n');
    });

    it('refuses to overwrite edits made after the run unless forced', async () => {
        await createSnapshot('run-2', dir);
        const file = path.join(dir, 'a.js');
        writeFileWithBackup('run-2', file, 'let x = 1\n');
        fs.writeFileSync(file, 'let x = 2 // edited later\n');

        const refused = await rollback('run-2', { path: dir });
        expect(refused.success).toBe(false);
        expect(refused.reason).toMatch(/--force/);

        const forced = await rollback('run-2', { path: dir, force: true });
        expect(forced.success).toBe(true);
        expect(fs.readFileSync(file, 'utf-8')).toBe('var x = 1\n');
    });

    it('supports dry runs, "latest" and run id prefixes', async () => {
        await createSnapshot('abcdef12-0000', dir);
        writeFileWithBackup('abcdef12-0000', path.join(dir, 'a.js'), 'changed\n');

        const dry = await rollback('latest', { path: dir, dryRun: true });
        expect(dry.success).toBe(true);
        expect(dry.files).toEqual(['a.js']);
        expect(fs.readFileSync(path.join(dir, 'a.js'), 'utf-8')).toBe('changed\n');

        expect(findSnapshot('abcdef12', dir)?.runId).toBe('abcdef12-0000');
        expect((await rollback('nope', { path: dir })).success).toBe(false);
    });

    it('refuses to write outside the scanned directory', async () => {
        await createSnapshot('run-3', dir);
        expect(() => writeFileWithBackup('run-3', path.join(dir, '..', 'escape.js'), 'x')).toThrow(/outside/);
    });
});
