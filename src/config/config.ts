/**
 * Configuration loading.
 *
 * FixGuard looks for, in order, in the scanned directory:
 *   .fixguardrc.json, .fixguardrc, fixguard.config.json, .fixguardrc.yml, .fixguardrc.yaml
 * or a file passed with --config. Everything is optional.
 */

import * as fs from 'fs';
import * as path from 'path';
import YAML from 'yaml';
import { Severity, parseSeverity } from '../core/severity';

export interface FixGuardConfig {
    /** Glob patterns (relative to the scanned directory) to skip */
    ignore: string[];
    /** Rule ids to drop from results, e.g. ["no-console", "missing-rate-limiting"] */
    disabledRules: string[];
    /** Minimum severity that makes `scan` exit non-zero ("none" to never fail) */
    failOn: Severity | 'none';
    /** Python interpreter used for the analysis layer */
    python: string;
    /** Run the project's test suite to verify applied fixes */
    runTests: boolean;
    /** Default AI settings for `heal` */
    ai: {
        provider?: string;
        model?: string;
        baseUrl?: string;
    };
}

export const CONFIG_FILENAMES = [
    '.fixguardrc.json',
    '.fixguardrc',
    'fixguard.config.json',
    '.fixguardrc.yml',
    '.fixguardrc.yaml'
];

export const DEFAULT_CONFIG: FixGuardConfig = {
    ignore: [],
    disabledRules: [],
    failOn: 'error',
    python: process.env.FIXGUARD_PYTHON || (process.platform === 'win32' ? 'python' : 'python3'),
    runTests: true,
    ai: {}
};

export function findConfigFile(baseDir: string): string | null {
    for (const name of CONFIG_FILENAMES) {
        const candidate = path.join(baseDir, name);
        if (fs.existsSync(candidate)) return candidate;
    }
    return null;
}

export function loadConfig(baseDir: string, explicitPath?: string): { config: FixGuardConfig; source: string | null } {
    const source = explicitPath ? path.resolve(explicitPath) : findConfigFile(baseDir);
    if (!source) return { config: { ...DEFAULT_CONFIG, ai: {} }, source: null };
    if (!fs.existsSync(source)) throw new Error(`Config file not found: ${source}`);

    const text = fs.readFileSync(source, 'utf-8');
    let raw: unknown;
    try {
        raw = /\.ya?ml$/i.test(source) ? YAML.parse(text) : JSON.parse(text);
    } catch (error) {
        throw new Error(`Could not parse config file ${source}: ${error instanceof Error ? error.message : error}`);
    }
    return { config: mergeConfig(raw), source };
}

export function mergeConfig(raw: unknown): FixGuardConfig {
    const config: FixGuardConfig = { ...DEFAULT_CONFIG, ai: {} };
    if (!raw || typeof raw !== 'object') return config;
    const r = raw as Record<string, unknown>;

    if (r.ignore !== undefined) config.ignore = stringArray(r.ignore, 'ignore');
    if (r.disabledRules !== undefined) config.disabledRules = stringArray(r.disabledRules, 'disabledRules');
    if (r.failOn !== undefined) config.failOn = parseSeverity(String(r.failOn));
    if (typeof r.python === 'string' && r.python) config.python = r.python;
    if (typeof r.runTests === 'boolean') config.runTests = r.runTests;
    if (r.ai && typeof r.ai === 'object') {
        const ai = r.ai as Record<string, unknown>;
        if (typeof ai.provider === 'string') config.ai.provider = ai.provider;
        if (typeof ai.model === 'string') config.ai.model = ai.model;
        if (typeof ai.baseUrl === 'string') config.ai.baseUrl = ai.baseUrl;
    }
    return config;
}

function stringArray(value: unknown, field: string): string[] {
    if (!Array.isArray(value) || !value.every(v => typeof v === 'string')) {
        throw new Error(`Config field "${field}" must be an array of strings`);
    }
    return value as string[];
}

export function defaultConfigFileContents(): string {
    return JSON.stringify({
        ignore: ['**/*.test.*', 'fixtures/**'],
        disabledRules: [],
        failOn: 'error',
        runTests: true,
        ai: { provider: 'ollama', model: 'codellama' }
    }, null, 2) + '\n';
}

/**
 * Minimal glob matcher supporting `**`, `*` and `?`, used for ignore patterns.
 */
export function globToRegExp(pattern: string): RegExp {
    let re = '';
    for (let i = 0; i < pattern.length; i++) {
        const ch = pattern[i];
        if (ch === '*') {
            if (pattern[i + 1] === '*') {
                // "**/" matches zero or more directories
                if (pattern[i + 2] === '/') {
                    re += '(?:.*/)?';
                    i += 2;
                } else {
                    re += '.*';
                    i += 1;
                }
            } else {
                re += '[^/]*';
            }
        } else if (ch === '?') {
            re += '[^/]';
        } else {
            re += ch.replace(/[.+^${}()|[\]\\]/g, '\\$&');
        }
    }
    return new RegExp(`^${re}$`);
}

export function matchesAny(relativePath: string, patterns: string[]): boolean {
    const normalized = relativePath.split(path.sep).join('/');
    const base = normalized.split('/').pop() || normalized;
    return patterns.some(p => {
        const re = globToRegExp(p);
        return re.test(normalized) || (!p.includes('/') && re.test(base));
    });
}
