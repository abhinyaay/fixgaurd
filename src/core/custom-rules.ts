/**
 * Project-specific regex rules from the configuration file:
 *
 *   "customRules": [{
 *     "id": "no-prod-url",
 *     "pattern": "api\\.mycompany\\.com",
 *     "message": "Use the API_URL setting instead of the production URL",
 *     "severity": "error",
 *     "files": ["src/**"]
 *   }]
 *
 * Each line of each matching text file is tested; findings take part in
 * suppression comments, disabledRules, baselines and --fail-on like any other.
 */

import * as fs from 'fs';
import * as path from 'path';
import { Finding } from '../bridge/bridge';
import { CustomRule, matchesAny } from '../config/config';
import { SKIP_DIRS } from './walk';

const MAX_FILE_BYTES = 1024 * 1024;

function* walk(dir: string): Generator<string> {
    let entries: fs.Dirent[];
    try {
        entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
        return;
    }
    for (const entry of entries.sort((a, b) => a.name.localeCompare(b.name))) {
        const full = path.join(dir, entry.name);
        if (entry.isDirectory()) {
            if (!SKIP_DIRS.has(entry.name)) yield* walk(full);
        } else if (entry.isFile()) {
            yield full;
        }
    }
}

function readText(file: string): string | null {
    try {
        if (fs.statSync(file).size > MAX_FILE_BYTES) return null;
        const buffer = fs.readFileSync(file);
        if (buffer.includes(0)) return null;  // binary
        return buffer.toString('utf-8');
    } catch {
        return null;
    }
}

export function runCustomRules(targetPath: string, baseDir: string, rules: CustomRule[], ignore: string[] = []): Finding[] {
    if (rules.length === 0) return [];
    const compiled = rules.map(rule => ({ rule, regex: new RegExp(rule.pattern, rule.flags || '') }));
    const target = path.resolve(targetPath);
    const files = fs.statSync(target).isFile() ? [target] : Array.from(walk(target));
    const findings: Finding[] = [];

    for (const file of files) {
        const relative = path.relative(baseDir, file).split(path.sep).join('/');
        if (ignore.length && matchesAny(relative, ignore)) continue;
        if (path.basename(file).startsWith('.fixguard')) continue;  // our own config / baseline
        const applicable = compiled.filter(({ rule }) => !rule.files || matchesAny(relative, rule.files));
        if (applicable.length === 0) continue;
        const text = readText(file);
        if (text === null) continue;
        const lines = text.split(/\r?\n/);
        lines.forEach((line, index) => {
            for (const { rule, regex } of applicable) {
                const match = regex.exec(line);
                if (!match) continue;
                findings.push({
                    rule: rule.id,
                    severity: rule.severity,
                    line: index + 1,
                    column: match.index + 1,
                    message: rule.message,
                    file,
                    category: rule.category === 'security' ? 'security' : 'custom',
                    cwe: rule.cwe,
                    owasp: rule.owasp,
                    recommendation: rule.recommendation,
                    tool: 'fixguard-custom'
                } as Finding);
            }
        });
    }
    return findings;
}
