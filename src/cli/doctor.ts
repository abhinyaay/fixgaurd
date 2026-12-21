/**
 * `fixguard doctor` - check every dependency FixGuard can use and explain
 * how to install what is missing.
 */

import { spawnSync } from 'child_process';
import * as path from 'path';
import chalk from 'chalk';
import { getPythonBridge, resolvePythonModulePath } from '../bridge/bridge';
import { findConfigFile, loadConfig } from '../config/config';
import { API_KEY_ENV, DEFAULT_MODELS, PROVIDERS } from '../ai/ai-provider';
import { VERSION } from '../version';

interface Check {
    name: string;
    ok: boolean;
    detail: string;
    required?: boolean;
    hint?: string;
}

function commandVersion(command: string, args: string[] = ['--version']): string | null {
    const result = spawnSync(command, args, { encoding: 'utf-8', timeout: 10000 });
    if (result.error || result.status !== 0) return null;
    return (result.stdout || result.stderr).trim().split('\n')[0];
}

export async function runDoctor(targetPath = '.'): Promise<boolean> {
    const baseDir = path.resolve(targetPath);
    const checks: Check[] = [];

    const nodeMajor = parseInt(process.versions.node.split('.')[0], 10);
    checks.push({ name: 'Node.js', ok: nodeMajor >= 18, detail: process.versions.node, required: true, hint: 'Install Node.js 18 or newer' });

    let python = 'python3';
    try {
        python = loadConfig(baseDir).config.python;
        const configFile = findConfigFile(baseDir);
        checks.push({ name: 'Config file', ok: true, detail: configFile ? path.relative(process.cwd(), configFile) : 'none (defaults)', hint: 'fixguard init' });
    } catch (error) {
        checks.push({ name: 'Config file', ok: false, detail: error instanceof Error ? error.message : String(error), required: true });
    }

    const bridge = getPythonBridge(python);
    const healthy = await bridge.healthCheck();
    const status = healthy ? await bridge.toolStatus(baseDir) : null;
    checks.push({
        name: 'Python analysis layer',
        ok: healthy,
        detail: healthy ? `${python} ${status?.data?.python || ''} (${resolvePythonModulePath()})` : `${python} not usable`,
        required: true,
        hint: 'Install Python 3.8+ or set FIXGUARD_PYTHON / "python" in the config'
    });

    const gitVersion = commandVersion('git');
    checks.push({ name: 'git', ok: !!gitVersion, detail: gitVersion || 'not found', hint: 'Optional: records the commit each run started from' });

    const tools = status?.data;
    checks.push({ name: 'ESLint', ok: !!tools?.eslint, detail: tools?.eslint ? 'found' : 'not found - built-in JS rules are used', hint: 'npm install -D eslint' });
    checks.push({ name: 'Ruff', ok: !!tools?.ruff, detail: tools?.ruff ? 'found' : 'not found - built-in Python rules are used', hint: 'pip install ruff' });
    checks.push({ name: 'Bandit', ok: !!tools?.bandit, detail: tools?.bandit ? 'found' : 'not found - built-in Python security rules are used', hint: 'pip install bandit' });
    checks.push({ name: 'pip-audit', ok: !!tools?.pip_audit, detail: tools?.pip_audit ? 'found - pinned requirements are checked for known vulnerabilities' : 'not found - Python dependencies are not audited', hint: 'pip install pip-audit' });
    checks.push({ name: 'Go (go vet)', ok: !!tools?.go, detail: tools?.go ? 'found' : 'not found - only built-in Go security rules run', hint: 'https://go.dev/dl/' });
    checks.push({ name: 'ShellCheck', ok: !!tools?.shellcheck, detail: tools?.shellcheck ? 'found' : 'not found - built-in shell rules are used', hint: 'brew install shellcheck / apt install shellcheck' });
    checks.push({ name: 'Semgrep', ok: !!tools?.semgrep, detail: tools?.semgrep ? 'found - code rules for Java, Ruby, PHP, C#, Rust and more (metrics off)' : 'not found - only FixGuard\'s own rules run', hint: 'pip install semgrep' });
    checks.push({ name: 'OSV-Scanner', ok: !!tools?.osv_scanner, detail: tools?.osv_scanner ? 'found - lockfiles of every ecosystem are checked; replaces npm audit and pip-audit' : 'not found - npm audit and pip-audit are used for dependencies', hint: 'https://google.github.io/osv-scanner/installation/' });
    checks.push({ name: 'npm audit', ok: !!tools?.npm, detail: tools?.npm ? 'available' : 'npm not found', hint: 'Comes with Node.js' });

    // AI providers (only needed for `heal`)
    let ollama = 'not running';
    try {
        const host = (process.env.OLLAMA_HOST || 'http://localhost:11434').replace(/\/$/, '');
        const response = await fetch(`${host.startsWith('http') ? host : `http://${host}`}/api/tags`, { signal: AbortSignal.timeout(2000) });
        if (response.ok) {
            const data = await response.json() as { models?: Array<{ name: string }> };
            const models = (data.models || []).map(m => m.name);
            ollama = models.length ? `running, models: ${models.slice(0, 5).join(', ')}` : 'running, no models pulled';
        }
    } catch {
        // not running
    }
    checks.push({ name: 'Ollama (heal, free/local)', ok: ollama.startsWith('running'), detail: ollama, hint: `ollama serve && ollama pull ${DEFAULT_MODELS.ollama}` });
    for (const provider of PROVIDERS.filter(p => API_KEY_ENV[p])) {
        const envVar = API_KEY_ENV[provider] as string;
        checks.push({ name: `${provider} key (heal)`, ok: !!process.env[envVar], detail: process.env[envVar] ? `${envVar} is set` : `${envVar} not set`, hint: 'Optional' });
    }

    console.log(chalk.blue.bold(`\n🩺 FixGuard doctor`) + chalk.gray(` v${VERSION}\n`));
    for (const check of checks) {
        const icon = check.ok ? chalk.green('✓') : check.required ? chalk.red('✗') : chalk.yellow('○');
        console.log(`  ${icon} ${check.name.padEnd(28)} ${chalk.gray(check.detail)}`);
        if (!check.ok && check.hint) console.log(`    ${' '.repeat(28)} ${chalk.cyan(check.hint)}`);
    }
    const ready = checks.filter(c => c.required).every(c => c.ok);
    console.log(ready
        ? chalk.green('\n  Ready to scan.\n')
        : chalk.red('\n  Required dependencies are missing (see ✗ above).\n'));
    return ready;
}
