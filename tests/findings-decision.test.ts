import * as fs from 'fs';
import * as path from 'path';
import { Finding } from '../src/bridge/bridge';
import { dedupeFindings, filterFindings, isSuppressed, sortFindings, countBySeverity } from '../src/core/findings';
import { DecisionEngine, findNewIssues } from '../src/decision/decision';
import { ExecutionMode } from '../src/cli/modes';
import { isFixable } from '../src/core/scanner';
import { cleanup, tempProject } from './helpers';

const f = (over: Partial<Finding>): Finding => ({ rule: 'r', severity: 'warning', line: 1, message: 'm', file: '/x.js', ...over });

describe('findings pipeline', () => {
    it('dedupes by file, line and rule', () => {
        const list = [f({}), f({}), f({ line: 2 }), f({ rule: 'other' })];
        expect(dedupeFindings(list)).toHaveLength(3);
    });

    it('sorts by severity then file then line', () => {
        const sorted = sortFindings([f({ severity: 'info' }), f({ severity: 'critical', line: 9 }), f({ severity: 'critical', line: 2 })]);
        expect(sorted.map(s => `${s.severity}:${s.line}`)).toEqual(['critical:2', 'critical:9', 'info:1']);
        expect(countBySeverity(sorted)).toMatchObject({ critical: 2, info: 1, warning: 0 });
    });

    it('honours inline suppression comments', () => {
        const lines = ['a == b // fixguard-ignore', 'c == d // fixguard-ignore: no-console', '// fixguard-ignore-next-line', 'e == f'];
        expect(isSuppressed(f({ line: 1, rule: 'eqeqeq' }), lines)).toBe(true);
        expect(isSuppressed(f({ line: 2, rule: 'eqeqeq' }), lines)).toBe(false);
        expect(isSuppressed(f({ line: 2, rule: 'no-console' }), lines)).toBe(true);
        expect(isSuppressed(f({ line: 4, rule: 'eqeqeq' }), lines)).toBe(true);
    });

    it('filters ignored paths and disabled rules', () => {
        const dir = tempProject({ 'src/a.js': 'x\n', 'gen/b.js': 'y\n' });
        try {
            const findings = [
                f({ file: path.join(dir, 'src/a.js') }),
                f({ file: path.join(dir, 'gen/b.js') }),
                f({ file: path.join(dir, 'src/a.js'), rule: 'no-console', line: 2 })
            ];
            const result = filterFindings(findings, { baseDir: dir, ignore: ['gen/**'], disabledRules: ['no-console'] });
            expect(result.kept).toHaveLength(1);
            expect(result.suppressed).toBe(2);
        } finally {
            cleanup(dir);
        }
    });
});

describe('decision engine', () => {
    const patch = (diff: string, confidence = 0.95) => ({ file: '/p/a.js', diff, confidence, description: 'd' });
    const smallDiff = '--- a/a.js\n+++ b/a.js\n@@ -1,3 +1,3 @@\n const password = env()\n-var x = 1\n+let x = 1\n end()\n';

    it('rejects everything in observe and ci modes', async () => {
        expect((await new DecisionEngine(ExecutionMode.OBSERVE).evaluate(patch(smallDiff), f({}))).approved).toBe(false);
        expect((await new DecisionEngine(ExecutionMode.CI).evaluate(patch(smallDiff), f({}))).approved).toBe(false);
    });

    it('only looks at changed lines for sensitive keywords', async () => {
        const engine = new DecisionEngine(ExecutionMode.SAFE_FIX);
        expect((await engine.evaluate(patch(smallDiff), f({}))).approved).toBe(true);
        const touchesAuth = '@@ -1 +1 @@\n-checkPassword(a)\n+checkPassword(b)\n';
        const verdict = await engine.evaluate(patch(touchesAuth), f({}));
        expect(verdict.approved).toBe(false);
        expect(verdict.reason).toMatch(/sensitive/);
    });

    it('applies the confidence threshold for the mode', async () => {
        expect((await new DecisionEngine(ExecutionMode.SAFE_FIX).evaluate(patch(smallDiff, 0.8), f({}))).approved).toBe(false);
        expect((await new DecisionEngine(ExecutionMode.GUIDED_REFACTOR).evaluate(patch(smallDiff, 0.8), f({}))).approved).toBe(true);
    });

    it('never auto-fixes errors in safe-fix mode', () => {
        expect(isFixable(f({ severity: 'error' }), ExecutionMode.SAFE_FIX)).toBe(false);
        expect(isFixable(f({ severity: 'warning' }), ExecutionMode.SAFE_FIX)).toBe(true);
        expect(isFixable(f({ severity: 'critical' }), ExecutionMode.GUIDED_REFACTOR)).toBe(true);
    });

    it('detects only newly introduced serious issues', () => {
        const before = [f({ severity: 'error', rule: 'a', line: 5 }), f({ severity: 'warning', rule: 'w' })];
        const shifted = [f({ severity: 'error', rule: 'a', line: 4 })];
        expect(findNewIssues(before, shifted)).toHaveLength(0);
        const worse = [...shifted, f({ severity: 'critical', rule: 'new' })];
        expect(findNewIssues(before, worse).map(x => x.rule)).toEqual(['new']);
    });

    it('verifyAll skips tests honestly when there is no test suite', async () => {
        const dir = tempProject({ 'a.js': 'x\n' });
        try {
            const result = await new DecisionEngine(ExecutionMode.SAFE_FIX).verifyAll(dir, {
                analyze: async () => [], baseline: [], runTests: true
            });
            expect(result.passed).toBe(true);
            expect(result.testsRun).toBe(0);
            expect(result.testsSkippedReason).toBe('No test suite detected');
        } finally {
            cleanup(dir);
        }
        expect(fs.existsSync(dir)).toBe(false);
    });
});
