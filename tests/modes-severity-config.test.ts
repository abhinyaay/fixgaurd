import * as path from 'path';
import { ExecutionMode, getCapabilities, parseMode } from '../src/cli/modes';
import { meetsThreshold, parseSeverity } from '../src/core/severity';
import { globToRegExp, loadConfig, matchesAny, mergeConfig } from '../src/config/config';
import { cleanup, tempProject } from './helpers';

describe('modes', () => {
    it('parses mode names and aliases', () => {
        expect(parseMode('observe')).toBe(ExecutionMode.OBSERVE);
        expect(parseMode('SAFE_FIX')).toBe(ExecutionMode.SAFE_FIX);
        expect(parseMode('guided_refactor')).toBe(ExecutionMode.GUIDED_REFACTOR);
        expect(parseMode('ci')).toBe(ExecutionMode.CI);
        expect(() => parseMode('yolo')).toThrow(/Unknown execution mode/);
    });

    it('only guided-refactor requires approval and only ci fails on severity', () => {
        expect(getCapabilities(ExecutionMode.GUIDED_REFACTOR).requiresApproval).toBe(true);
        expect(getCapabilities(ExecutionMode.SAFE_FIX).canAutoFix).toBe(true);
        expect(getCapabilities(ExecutionMode.OBSERVE).canAutoFix).toBe(false);
        expect(getCapabilities(ExecutionMode.CI).failOnHighSeverity).toBe(true);
    });
});

describe('severity', () => {
    it('compares against thresholds', () => {
        expect(meetsThreshold('critical', 'error')).toBe(true);
        expect(meetsThreshold('error', 'error')).toBe(true);
        expect(meetsThreshold('warning', 'error')).toBe(false);
        expect(meetsThreshold('critical', 'none')).toBe(false);
    });

    it('parses severities and common synonyms', () => {
        expect(parseSeverity('HIGH')).toBe('error');
        expect(parseSeverity('medium')).toBe('warning');
        expect(parseSeverity('none')).toBe('none');
        expect(() => parseSeverity('urgent')).toThrow();
    });
});

describe('config', () => {
    it('uses defaults when no file exists', () => {
        const dir = tempProject({});
        try {
            const { config, source } = loadConfig(dir);
            expect(source).toBeNull();
            expect(config.failOn).toBe('error');
            expect(config.ignore).toEqual([]);
        } finally {
            cleanup(dir);
        }
    });

    it('loads JSON and YAML config files', () => {
        const json = tempProject({ '.fixguardrc.json': JSON.stringify({ ignore: ['gen/**'], failOn: 'warning', disabledRules: ['no-console'] }) });
        const yaml = tempProject({ '.fixguardrc.yml': 'failOn: critical\nrunTests: false\nai:\n  provider: groq\n' });
        try {
            const a = loadConfig(json).config;
            expect(a.ignore).toEqual(['gen/**']);
            expect(a.failOn).toBe('warning');
            expect(a.disabledRules).toEqual(['no-console']);
            const b = loadConfig(yaml).config;
            expect(b.failOn).toBe('critical');
            expect(b.runTests).toBe(false);
            expect(b.ai.provider).toBe('groq');
        } finally {
            cleanup(json);
            cleanup(yaml);
        }
    });

    it('rejects invalid config values with a clear error', () => {
        expect(() => mergeConfig({ ignore: 'src' })).toThrow(/array of strings/);
        const dir = tempProject({ '.fixguardrc.json': '{ not json' });
        try {
            expect(() => loadConfig(dir)).toThrow(/Could not parse/);
        } finally {
            cleanup(dir);
        }
        expect(() => loadConfig('.', path.join('does', 'not', 'exist.json'))).toThrow(/not found/);
    });

    it('matches glob ignore patterns', () => {
        expect(globToRegExp('**/*.test.ts').test('src/a/b.test.ts')).toBe(true);
        expect(globToRegExp('**/*.test.ts').test('b.test.ts')).toBe(true);
        expect(globToRegExp('src/*.js').test('src/a/b.js')).toBe(false);
        expect(matchesAny('fixtures/x/y.py', ['fixtures/**'])).toBe(true);
        expect(matchesAny('deep/dir/secrets.env', ['*.env'])).toBe(true);
        expect(matchesAny('src/app.ts', ['fixtures/**', '*.env'])).toBe(false);
    });
});
