/**
 * Python Bridge - Communication layer between TypeScript and Python
 *
 * TypeScript handles "what happens" (orchestration)
 * Python handles "how code changes" (transformation)
 *
 * Arguments are sent to python/bridge_runner.py as JSON on stdin. They are
 * never spliced into Python source, so paths containing quotes, backslashes
 * or newlines are handled safely and cannot inject code.
 */

import { spawn } from 'child_process';
import * as fs from 'fs';
import * as path from 'path';
import { logger } from '../logging/logger';
import { Severity } from '../core/severity';

export interface PythonCallResult<T = unknown> {
    success: boolean;
    data?: T;
    error?: string;
}

export interface AnalysisRequest {
    file: string;
    language: string;
    analyzerType: 'static' | 'security' | 'secrets' | 'infra' | 'semgrep' | 'dependencies';
    ignore?: string[];
    /** semgrepConfigs (string[]) for 'semgrep'; skipDependencyAudit (boolean) for 'security' */
    options?: Record<string, unknown>;
}

export interface TransformRequest {
    file: string;
    content: string;
    transform: string;
    options?: Record<string, unknown>;
}

export interface FixRequest {
    file: string;
    finding: Finding;
    mode: 'safe-fix' | 'guided-refactor';
}

export interface Finding {
    rule: string;
    severity: Severity;
    line: number;
    column?: number;
    message: string;
    file?: string;
    category?: string;
    cwe?: string;
    owasp?: string;
    tool?: string;
    recommendation?: string;
}

export interface Patch {
    file: string;
    diff: string;
    confidence: number;
    description: string;
    rule?: string;
    line?: number;
    /** sha256 of the file content the patch was computed from */
    originalHash?: string;
    /** Full replacement content; when present it is preferred over `diff` */
    newContent?: string;
}

export interface ToolStatus {
    python: string;
    eslint: boolean;
    ruff: boolean;
    bandit: boolean;
    npm: boolean;
    git: boolean;
    go?: boolean;
    shellcheck?: boolean;
    pip_audit?: boolean;
    semgrep?: boolean;
    osv_scanner?: boolean;
}

const DEFAULT_TIMEOUT_MS = 10 * 60 * 1000;

/** Locate the bundled python/ directory (works from src/ and dist/). */
export function resolvePythonModulePath(): string {
    const candidates = [
        process.env.FIXGUARD_PYTHON_PATH,
        path.join(__dirname, '..', '..', 'python'),
        path.join(__dirname, '..', 'python')
    ].filter((c): c is string => !!c);
    for (const candidate of candidates) {
        if (fs.existsSync(path.join(candidate, 'bridge_runner.py'))) return candidate;
    }
    return candidates[candidates.length - 1];
}

/**
 * Python Bridge class - manages communication with Python transformation layer
 */
export class PythonBridge {
    private pythonPath: string;
    private modulePath: string;
    private timeoutMs: number;

    constructor(pythonPath: string = process.env.FIXGUARD_PYTHON || 'python3', timeoutMs = DEFAULT_TIMEOUT_MS) {
        this.pythonPath = pythonPath;
        this.modulePath = resolvePythonModulePath();
        this.timeoutMs = timeoutMs;
    }

    getPythonPath(): string {
        return this.pythonPath;
    }

    /**
     * Call a Python module function
     */
    async call<T>(module: string, method: string, args: Record<string, unknown>): Promise<PythonCallResult<T>> {
        const runner = path.join(this.modulePath, 'bridge_runner.py');
        if (!fs.existsSync(runner)) {
            return { success: false, error: `Python layer not found at ${this.modulePath}` };
        }

        return new Promise((resolve) => {
            let settled = false;
            const finish = (result: PythonCallResult<T>) => {
                if (!settled) {
                    settled = true;
                    resolve(result);
                }
            };

            const proc = spawn(this.pythonPath, [runner, module, method], {
                env: { ...process.env, PYTHONDONTWRITEBYTECODE: '1', PYTHONIOENCODING: 'utf-8' }
            });
            let stdout = '';
            let stderr = '';

            const timer = setTimeout(() => {
                proc.kill();
                finish({ success: false, error: `Python call ${module}.${method} timed out` });
            }, this.timeoutMs);

            proc.stdout.on('data', (data) => { stdout += data.toString(); });
            proc.stderr.on('data', (data) => { stderr += data.toString(); });

            proc.on('close', (code) => {
                clearTimeout(timer);
                if (stderr.trim()) {
                    logger.warn('Python stderr', { module, method, code, stderr: stderr.slice(0, 2000) });
                }
                // The runner prints exactly one JSON line; take the last non-empty line.
                const lastLine = stdout.trim().split('\n').filter(Boolean).pop() || '';
                try {
                    finish(JSON.parse(lastLine));
                } catch {
                    finish({
                        success: false,
                        error: `Failed to parse Python output: ${(stdout || stderr).slice(0, 500)}`
                    });
                }
            });

            proc.on('error', (error) => {
                clearTimeout(timer);
                finish({
                    success: false,
                    error: `Failed to start Python (${this.pythonPath}): ${error.message}`
                });
            });

            proc.stdin.on('error', () => { /* process exited early; reported via close */ });
            proc.stdin.end(JSON.stringify(args));
        });
    }

    /** Run static / security / secret analysis on a file or directory */
    async analyze(request: AnalysisRequest): Promise<PythonCallResult<Finding[]>> {
        return this.call<Finding[]>('analyzers.analyzer', 'analyze', { ...request });
    }

    /** Generate a fix for a finding */
    async generateFix(request: FixRequest): Promise<PythonCallResult<Patch | null>> {
        return this.call<Patch | null>('fixers.fix_generator', 'generate_fix', { ...request, finding: { ...request.finding } });
    }

    /** List the rules FixGuard knows how to fix */
    async availableFixers(): Promise<PythonCallResult<Array<{ rule: string; description: string; confidence: number; auto_fixable: boolean }>>> {
        return this.call('fixers.fix_generator', 'get_available_fixers', {});
    }

    /** Apply a code transformation */
    async transform(request: TransformRequest): Promise<PythonCallResult<string>> {
        return this.call<string>('transformers.ast_transformer', 'transform', {
            file: request.file,
            content: request.content,
            transform_type: request.transform,
            options: request.options
        });
    }

    /** Run security hardening analysis */
    async analyzeSecurityHardening(filePath: string, ignore: string[] = []): Promise<PythonCallResult<Finding[]>> {
        return this.call<Finding[]>('security.security_hardening', 'analyze', { file: filePath, ignore });
    }

    /** Generate security hardening patches */
    async generateSecurityFixes(findings: Finding[]): Promise<PythonCallResult<Patch[]>> {
        return this.call<Patch[]>('security.security_hardening', 'generate_fixes', { findings });
    }

    /** Which external analysis tools are installed */
    async toolStatus(target: string): Promise<PythonCallResult<ToolStatus>> {
        return this.call<ToolStatus>('analyzers.analyzer', 'tool_status', { target });
    }

    /** Health check - verify Python is available and modules load */
    async healthCheck(): Promise<boolean> {
        const result = await this.call<boolean>('analyzers.analyzer', 'health_check', {});
        return result.success && result.data === true;
    }
}

// Singleton instances keyed by interpreter
const bridges = new Map<string, PythonBridge>();

export function getPythonBridge(pythonPath?: string): PythonBridge {
    const key = pythonPath || process.env.FIXGUARD_PYTHON || 'python3';
    let bridge = bridges.get(key);
    if (!bridge) {
        bridge = new PythonBridge(key);
        bridges.set(key, bridge);
    }
    return bridge;
}
