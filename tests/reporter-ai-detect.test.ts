import * as path from 'path';
import { RunRecord } from '../src/core/run-store';
import { generateHtmlReport, generateMarkdownReport, generateSarifReport, parseReportFormat } from '../src/reporting/reporter';
import { createAIProvider, DEFAULT_MODELS, extractCode, looksLikeFullFile, parseProvider } from '../src/ai/ai-provider';
import { detectEnvironment } from '../src/detection/detector';
import { resolveSourceFile } from '../src/core/heal';
import { cleanup, tempProject } from './helpers';

function record(over: Partial<RunRecord> = {}): RunRecord {
    return {
        runId: '12345678-aaaa', version: '0.2.0', startedAt: '2026-01-01T00:00:00Z', finishedAt: '2026-01-01T00:00:01Z',
        durationMs: 1000, mode: 'observe', targetPath: '/p', baseDir: '/p',
        environment: { languages: ['javascript'], frameworks: [], buildSystems: [], testFrameworks: [], packageManagers: [], runtimes: [], apiLayers: [] },
        toolsUsed: ['fixguard-builtin'], warnings: [], suppressedCount: 0,
        findings: [
            { rule: 'secret-detection', severity: 'critical', line: 3, column: 7, message: 'Potential hardcoded API Key detected', file: 'app.js', cwe: 'CWE-798', owasp: 'A07:2021' },
            { rule: 'secret-detection', severity: 'critical', line: 9, message: 'Potential hardcoded API Key detected', file: 'b.js', cwe: 'CWE-798' },
            { rule: 'eqeqeq', severity: 'warning', line: 4, message: 'Use === <b>', file: 'app.js' }
        ],
        patchesApplied: [], patchesProposed: [], patchesRejected: [],
        securityHardening: { checked: [], applied: [], proposed: [] },
        tests: { framework: 'unknown', run: 0, passed: 0 },
        rolledBack: false, failOn: 'none', exitCode: 0, aiInvolvement: false,
        ...over
    };
}

describe('reports', () => {
    it('produces valid SARIF with unique rules and real locations', () => {
        const sarif = JSON.parse(generateSarifReport(record()));
        const run = sarif.runs[0];
        expect(sarif.version).toBe('2.1.0');
        expect(run.tool.driver.rules.map((r: { id: string }) => r.id)).toEqual(['secret-detection', 'eqeqeq']);
        expect(run.results).toHaveLength(3);
        expect(run.results[0].locations[0].physicalLocation.artifactLocation.uri).toBe('app.js');
        expect(run.results[0].level).toBe('error');
        expect(run.results[2].ruleIndex).toBe(1);
    });

    it('markdown includes locations, mode and suggestions', () => {
        const md = generateMarkdownReport(record({ mode: 'ci' }));
        expect(md).toContain('**Mode:** ci');
        expect(md).toContain('`app.js:3`');
        expect(md).toContain('| 🔴 Critical | 2 |');
        expect(md).toMatch(/Move hardcoded secrets/);
    });

    it('html escapes finding text', () => {
        const html = generateHtmlReport(record());
        expect(html).toContain('Use === &lt;b&gt;');
        expect(html).not.toContain('Use === <b>');
        expect(html.startsWith('<!DOCTYPE html>')).toBe(true);
    });

    it('parses format names', () => {
        expect(parseReportFormat('md')).toBe('markdown');
        expect(parseReportFormat('HTML')).toBe('html');
        expect(() => parseReportFormat('pdf')).toThrow();
    });
});

describe('AI providers', () => {
    it('picks a sensible default model per provider', () => {
        expect(DEFAULT_MODELS.ollama).toBe('codellama');
        expect(DEFAULT_MODELS.anthropic).toMatch(/^claude-/);
        expect(parseProvider('GROQ')).toBe('groq');
        expect(() => parseProvider('skynet')).toThrow();
    });

    it('requires API keys for cloud providers', () => {
        const saved = process.env.OPENAI_API_KEY;
        delete process.env.OPENAI_API_KEY;
        try {
            expect(() => createAIProvider({ provider: 'openai', model: '' })).toThrow(/OPENAI_API_KEY/);
        } finally {
            if (saved !== undefined) process.env.OPENAI_API_KEY = saved;
        }
        expect(() => createAIProvider({ provider: 'ollama', model: '' })).not.toThrow();
    });

    it('extracts the largest fenced code block', () => {
        const reply = 'Sure!\n```js\nx\n```\nand the file:\n```javascript\nconst a = 1;\nconst b = 2;\n```\n';
        expect(extractCode(reply)).toBe('const a = 1;\nconst b = 2;\n');
        expect(extractCode('plain code')).toBe('plain code\n');
    });

    it('rejects snippets that would truncate a file', () => {
        const original = Array.from({ length: 40 }, (_, i) => `line ${i}`).join('\n');
        expect(looksLikeFullFile(original, 'line 3')).toBe(false);
        expect(looksLikeFullFile(original, original.replace('line 3', 'line three'))).toBe(true);
    });
});

describe('environment detection', () => {
    it('does not report TypeScript just because package.json exists', async () => {
        const dir = tempProject({ 'package.json': JSON.stringify({ dependencies: { express: '4' } }), 'app.js': 'x\n' });
        try {
            const env = await detectEnvironment(dir);
            expect(env.languages).toEqual(['javascript']);
            expect(env.frameworks).toContain('express');
            expect(env.apiLayers).toContain('rest');
        } finally {
            cleanup(dir);
        }
    });

    it('detects Python frameworks from requirements.txt', async () => {
        const dir = tempProject({ 'requirements.txt': 'Flask==3.0\nrequests>=2\n', 'app.py': 'x = 1\n' });
        try {
            const env = await detectEnvironment(dir);
            expect(env.languages).toEqual(['python']);
            expect(env.frameworks).toContain('flask');
        } finally {
            cleanup(dir);
        }
    });

    it('handles a single file target', async () => {
        const dir = tempProject({ 'tool.py': 'x = 1\n', 'other.js': 'y\n' });
        try {
            expect((await detectEnvironment(path.join(dir, 'tool.py'))).languages).toEqual(['python']);
        } finally {
            cleanup(dir);
        }
    });
});

describe('heal: test -> source mapping', () => {
    it('maps common test layouts to their source files', async () => {
        const dir = tempProject({
            'src/math.ts': 'export {}\n',
            '__tests__/math.test.ts': '',
            'calc.py': '',
            'tests/test_calc.py': '',
            'lib/deep/util.js': '',
            'spec/util.spec.js': ''
        });
        try {
            expect(await resolveSourceFile(path.join(dir, '__tests__/math.test.ts'), dir)).toBe(path.join(dir, 'src/math.ts'));
            expect(await resolveSourceFile('tests/test_calc.py', dir)).toBe(path.join(dir, 'calc.py'));
            expect(await resolveSourceFile('spec/util.spec.js', dir)).toBe(path.join(dir, 'lib/deep/util.js'));
            expect(await resolveSourceFile('tests/test_missing.py', dir)).toBeNull();
        } finally {
            cleanup(dir);
        }
    });
});
