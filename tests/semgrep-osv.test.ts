/**
 * Semgrep and OSV-Scanner: config, tool selection, overlap removal, and a
 * scan with stand-in executables on the PATH.
 */
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { mergeConfig } from '../src/config/config';
import { resolveExtraTools, runScan } from '../src/core/scanner';
import { dropSemgrepOverlaps } from '../src/core/findings';
import { ExecutionMode } from '../src/cli/modes';
import { ToolStatus } from '../src/bridge/bridge';
import { loadRun } from '../src/core/run-store';
import { cleanup, tempProject } from './helpers';

jest.setTimeout(120000);

const baseTools: ToolStatus = { python: '3', eslint: false, ruff: false, bandit: false, npm: false, git: true };

describe('config', () => {
    it('defaults to running each tool when it is installed', () => {
        const config = mergeConfig({});
        expect(config.semgrep).toEqual({ enabled: 'auto', config: [], minConfidence: 'medium' });
        expect(config.osvScanner).toEqual({ enabled: 'auto' });
    });

    it('accepts booleans, objects and a single rule set', () => {
        expect(mergeConfig({ semgrep: false, osvScanner: true })).toMatchObject({ semgrep: { enabled: false }, osvScanner: { enabled: true } });
        expect(mergeConfig({ semgrep: { config: 'p/python', minConfidence: 'low' } }).semgrep).toEqual({ enabled: 'auto', config: ['p/python'], minConfidence: 'low' });
        expect(() => mergeConfig({ semgrep: { minConfidence: 'some' } })).toThrow(/minConfidence/);
        expect(mergeConfig({ semgrep: { enabled: true, config: ['p/java', '.semgrep.yml'] } }).semgrep.config).toEqual(['p/java', '.semgrep.yml']);
        expect(() => mergeConfig({ semgrep: 'yes' })).toThrow(/semgrep.enabled/);
        expect(() => mergeConfig({ osvScanner: { enabled: 1 } })).toThrow(/osvScanner.enabled/);
        // Defaults are not shared between loads
        mergeConfig({ semgrep: { config: ['x'] } });
        expect(mergeConfig({}).semgrep.config).toEqual([]);
    });
});

describe('choosing the tools', () => {
    const config = (semgrep: boolean | 'auto', osv: boolean | 'auto') => ({
        semgrep: { enabled: semgrep, config: ['p/x'], minConfidence: 'high' as const }, osvScanner: { enabled: osv }
    });

    it('runs installed tools unless turned off', () => {
        const installed = { ...baseTools, semgrep: true, osv_scanner: true };
        expect(resolveExtraTools(config('auto', 'auto'), installed)).toEqual({ extras: { semgrepConfigs: ['p/x'], semgrepMinConfidence: 'high', osv: true }, warnings: [] });
        expect(resolveExtraTools(config(false, false), installed).extras).toEqual({});
    });

    it('warns only when a tool the config requires is missing', () => {
        expect(resolveExtraTools(config('auto', 'auto'), baseTools)).toEqual({ extras: {}, warnings: [] });
        const { warnings } = resolveExtraTools(config(true, true), baseTools);
        expect(warnings).toEqual([expect.stringMatching(/Semgrep is enabled.*pip install semgrep/), expect.stringMatching(/OSV-Scanner is enabled/)]);
    });
});

describe('overlap with other tools', () => {
    it('drops a Semgrep finding when another tool reported the same CWE on the same line', () => {
        const kept = dropSemgrepOverlaps([
            { rule: 'B602', severity: 'error', line: 6, message: '', file: '/p/a.py', cwe: 'CWE-78', tool: 'fixguard-builtin' },
            { rule: 'shell-true', severity: 'error', line: 6, message: '', file: '/p/a.py', cwe: 'CWE-78', tool: 'semgrep' },
            { rule: 'other-cwe', severity: 'warning', line: 6, message: '', file: '/p/a.py', cwe: 'CWE-79', tool: 'semgrep' },
            { rule: 'other-line', severity: 'warning', line: 7, message: '', file: '/p/a.py', cwe: 'CWE-78', tool: 'semgrep' },
            { rule: 'no-cwe', severity: 'info', line: 6, message: '', file: '/p/a.py', tool: 'semgrep' }
        ]);
        expect(kept.map(f => f.rule)).toEqual(['B602', 'other-cwe', 'other-line', 'no-cwe']);
    });
});

describe('scan with Semgrep and OSV-Scanner installed', () => {
    let bin: string;
    const originalPath = process.env.PATH;
    let stdoutSpy: jest.SpyInstance;

    beforeAll(() => {
        bin = fs.mkdtempSync(path.join(os.tmpdir(), 'fixguard-bin-'));
        const semgrep = JSON.stringify({ errors: [], results: [{
            check_id: 'java.lang.security.audit.formatted-sql-string.formatted-sql-string', path: 'src/Main.java',
            start: { line: 2, col: 5 }, extra: { message: 'SQL built from strings', severity: 'ERROR',
                metadata: { category: 'security', cwe: ['CWE-89: SQL Injection'], owasp: ['A03:2021 - Injection'] } }
        }] });
        fs.writeFileSync(path.join(bin, 'semgrep'), `#!/bin/sh\ncat <<'JSON'\n${semgrep}\nJSON\n`, { mode: 0o755 });
        fs.writeFileSync(path.join(bin, 'osv-scanner'), `#!/bin/sh
for last; do :; done
cat <<JSON
{"results":[{"source":{"path":"$last/pom.xml","type":"lockfile"},"packages":[{"package":{"name":"org.apache.logging.log4j:log4j-core","version":"2.14.1","ecosystem":"Maven"},"groups":[{"ids":["GHSA-jfh8-c2jp-5v3q"],"max_severity":"10.0"}],"vulnerabilities":[{"id":"GHSA-jfh8-c2jp-5v3q","aliases":["CVE-2021-44228"],"summary":"Remote code injection in Log4j","affected":[{"package":{"name":"org.apache.logging.log4j:log4j-core"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"2.13.0"},{"fixed":"2.15.0"}]}]}]}]}]}]}
JSON
exit 1
`, { mode: 0o755 });
        process.env.PATH = `${bin}${path.delimiter}${originalPath}`;
    });
    afterAll(() => {
        process.env.PATH = originalPath;
        fs.rmSync(bin, { recursive: true, force: true });
    });
    beforeEach(() => { stdoutSpy = jest.spyOn(process.stdout, 'write').mockImplementation(() => true); });
    afterEach(() => stdoutSpy.mockRestore());

    it('reports their findings and covers languages FixGuard has no rules for', async () => {
        const dir = tempProject({
            'pom.xml': '<project>\n  <dependency>\n    <artifactId>log4j-core</artifactId>\n    <version>2.14.1</version>\n  </dependency>\n</project>\n',
            'src/Main.java': 'class Main {\n  Object q(java.sql.Statement s, String n) throws Exception { return s.executeQuery("x" + n); }\n}\n'
        });
        try {
            const result = await runScan(dir, ExecutionMode.OBSERVE, { quiet: true });
            const byTool = (tool: string) => result.findings.filter(f => f.tool === tool);
            expect(byTool('semgrep').map(f => [path.relative(dir, String(f.file)), f.line, f.rule, f.severity])).toEqual([
                ['src/Main.java', 2, 'java.lang.security.audit.formatted-sql-string', 'error']
            ]);
            expect(byTool('osv-scanner').map(f => [path.relative(dir, String(f.file)), f.line, f.severity, f.message])).toEqual([
                ['pom.xml', 3, 'critical', 'org.apache.logging.log4j:log4j-core 2.14.1 (Maven) has 1 known vulnerability: ' +
                    'CVE-2021-44228 - Remote code injection in Log4j (upgrade to 2.15.0 or later)']
            ]);
            expect(loadRun(dir, result.runId)?.toolsUsed).toEqual(expect.arrayContaining(['semgrep', 'osv-scanner']));
            expect(result.warnings.join('\n')).not.toMatch(/No linters for java/);
        } finally {
            cleanup(dir);
        }
    });

    it('can be turned off in the config', async () => {
        const dir = tempProject({
            '.fixguardrc.json': JSON.stringify({ semgrep: false, osvScanner: false }),
            'src/Main.java': 'class Main {}\n'
        });
        try {
            const result = await runScan(dir, ExecutionMode.OBSERVE, { quiet: true });
            expect(loadRun(dir, result.runId)?.toolsUsed).not.toEqual(expect.arrayContaining(['semgrep']));
            expect(result.findings.filter(f => f.tool === 'semgrep' || f.tool === 'osv-scanner')).toEqual([]);
            expect(result.warnings.join('\n')).toMatch(/No linters for java/);
        } finally {
            cleanup(dir);
        }
    });
});
