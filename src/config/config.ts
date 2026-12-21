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
    /** Project-specific regex rules */
    customRules: CustomRule[];
    /** Semgrep: "auto" runs it when installed. config: rule sets (default: the
     *  project's .semgrep.yml or .semgrep/, else "p/default") */
    semgrep: { enabled: ToolSwitch; config: string[]; minConfidence: Confidence };
    /** OSV-Scanner: checks lockfiles of every ecosystem; replaces npm audit and pip-audit when it runs */
    osvScanner: { enabled: ToolSwitch };
    /** Default AI settings for `heal` */
    ai: {
        provider?: string;
        model?: string;
        baseUrl?: string;
    };
}

/** Semgrep rules carry a confidence label; "low" ones are mostly false positives */
export type Confidence = 'low' | 'medium' | 'high';

/** true = required (warn when missing), false = never run, "auto" = run when installed */
export type ToolSwitch = boolean | 'auto';

export interface CustomRule {
    /** Rule id shown in findings and usable in disabledRules / fixguard-ignore */
    id: string;
    /** Regular expression tested against each line */
    pattern: string;
    message: string;
    severity: Severity;
    /** Globs (relative to the scanned directory) the rule applies to; default: every file */
    files?: string[];
    /** Regex flags: any of "i", "u" */
    flags?: string;
    /** "custom" (default) or "security" (counts as a security finding) */
    category?: 'custom' | 'security';
    recommendation?: string;
    cwe?: string;
    owasp?: string;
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
    customRules: [],
    semgrep: { enabled: 'auto', config: [], minConfidence: 'medium' },
    osvScanner: { enabled: 'auto' },
    ai: {}
};

function freshDefaults(): FixGuardConfig {
    return { ...DEFAULT_CONFIG, customRules: [], ai: {}, semgrep: { enabled: 'auto', config: [], minConfidence: 'medium' }, osvScanner: { enabled: 'auto' } };
}

export function findConfigFile(baseDir: string): string | null {
    for (const name of CONFIG_FILENAMES) {
        const candidate = path.join(baseDir, name);
        if (fs.existsSync(candidate)) return candidate;
    }
    return null;
}

export function loadConfig(baseDir: string, explicitPath?: string): { config: FixGuardConfig; source: string | null } {
    const source = explicitPath ? path.resolve(explicitPath) : findConfigFile(baseDir);
    if (!source) return { config: freshDefaults(), source: null };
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
    const config = freshDefaults();
    if (!raw || typeof raw !== 'object') return config;
    const r = raw as Record<string, unknown>;

    if (r.ignore !== undefined) config.ignore = stringArray(r.ignore, 'ignore');
    if (r.disabledRules !== undefined) config.disabledRules = stringArray(r.disabledRules, 'disabledRules');
    if (r.failOn !== undefined) config.failOn = parseSeverity(String(r.failOn));
    if (typeof r.python === 'string' && r.python) config.python = r.python;
    if (typeof r.runTests === 'boolean') config.runTests = r.runTests;
    if (r.customRules !== undefined) config.customRules = parseCustomRules(r.customRules);
    if (r.semgrep !== undefined) {
        const s = typeof r.semgrep === 'object' && r.semgrep !== null ? r.semgrep as Record<string, unknown> : { enabled: r.semgrep };
        if (s.enabled !== undefined) config.semgrep.enabled = toolSwitch(s.enabled, 'semgrep.enabled');
        if (s.config !== undefined) config.semgrep.config = typeof s.config === 'string' ? [s.config] : stringArray(s.config, 'semgrep.config');
        if (s.minConfidence !== undefined) {
            if (s.minConfidence !== 'low' && s.minConfidence !== 'medium' && s.minConfidence !== 'high') {
                throw new Error('Config field "semgrep.minConfidence" must be "low", "medium" or "high"');
            }
            config.semgrep.minConfidence = s.minConfidence;
        }
    }
    if (r.osvScanner !== undefined) {
        const o = typeof r.osvScanner === 'object' && r.osvScanner !== null ? r.osvScanner as Record<string, unknown> : { enabled: r.osvScanner };
        if (o.enabled !== undefined) config.osvScanner.enabled = toolSwitch(o.enabled, 'osvScanner.enabled');
    }
    if (r.ai && typeof r.ai === 'object') {
        const ai = r.ai as Record<string, unknown>;
        if (typeof ai.provider === 'string') config.ai.provider = ai.provider;
        if (typeof ai.model === 'string') config.ai.model = ai.model;
        if (typeof ai.baseUrl === 'string') config.ai.baseUrl = ai.baseUrl;
    }
    return config;
}

function toolSwitch(value: unknown, field: string): ToolSwitch {
    if (value === true || value === false || value === 'auto') return value;
    throw new Error(`Config field "${field}" must be true, false or "auto"`);
}

const RULE_ID_RE = /^[A-Za-z][\w@/.-]*$/;

export function parseCustomRules(value: unknown): CustomRule[] {
    if (!Array.isArray(value)) throw new Error('Config field "customRules" must be an array');
    const seen = new Set<string>();
    return value.map((raw, index) => {
        const where = `customRules[${index}]`;
        if (!raw || typeof raw !== 'object') throw new Error(`${where} must be an object`);
        const r = raw as Record<string, unknown>;
        if (typeof r.id !== 'string' || !RULE_ID_RE.test(r.id)) {
            throw new Error(`${where}.id must be a name like "no-prod-url" (letters, digits, - _ . / @)`);
        }
        if (seen.has(r.id)) throw new Error(`${where}.id "${r.id}" is used twice`);
        seen.add(r.id);
        if (typeof r.pattern !== 'string' || !r.pattern) throw new Error(`${where}.pattern must be a regular expression string`);
        if (typeof r.message !== 'string' || !r.message) throw new Error(`${where}.message is required`);
        const flags = r.flags === undefined ? '' : String(r.flags);
        if (!/^[iu]*$/.test(flags)) throw new Error(`${where}.flags may only contain "i" and "u"`);
        try {
            new RegExp(r.pattern, flags);
        } catch (error) {
            throw new Error(`${where}.pattern is not a valid regular expression: ${error instanceof Error ? error.message : error}`);
        }
        const severity = r.severity === undefined ? 'warning' : parseSeverity(String(r.severity));
        if (severity === 'none') throw new Error(`${where}.severity must be info, warning, error or critical`);
        const category = r.category === undefined ? 'custom' : r.category;
        if (category !== 'custom' && category !== 'security') throw new Error(`${where}.category must be "custom" or "security"`);
        const rule: CustomRule = { id: r.id, pattern: r.pattern, message: r.message, severity, flags, category };
        if (r.files !== undefined) rule.files = stringArray(r.files, `${where}.files`);
        for (const key of ['recommendation', 'cwe', 'owasp'] as const) {
            if (typeof r[key] === 'string') rule[key] = r[key] as string;
        }
        return rule;
    });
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
        customRules: [
            {
                id: 'no-todo-fixme',
                pattern: '\\b(TODO|FIXME)\\b',
                message: 'Unresolved TODO/FIXME',
                severity: 'info',
                files: ['src/**']
            }
        ],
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
