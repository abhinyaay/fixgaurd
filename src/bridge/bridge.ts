/**
 * Python Bridge - Communication layer between TypeScript and Python
 * 
 * TypeScript handles "what happens" (orchestration)
 * Python handles "how code changes" (transformation)
 */

import { spawn } from 'child_process';
import * as path from 'path';
import { logger } from '../logging/logger';

export interface PythonCallResult<T = unknown> {
    success: boolean;
    data?: T;
    error?: string;
}

export interface AnalysisRequest {
    file: string;
    language: string;
    analyzerType: 'static' | 'security';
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
    severity: 'info' | 'warning' | 'error' | 'critical';
    line: number;
    column?: number;
    message: string;
    file?: string;
    category?: string;
    cwe?: string;
    owasp?: string;
}

export interface Patch {
    file: string;
    diff: string;
    confidence: number;
    description: string;
}

/**
 * Python Bridge class - manages communication with Python transformation layer
 */
export class PythonBridge {
    private pythonPath: string;
    private modulePath: string;

    constructor(pythonPath: string = 'python3') {
        this.pythonPath = pythonPath;
        this.modulePath = path.join(__dirname, '../../python');
    }

    /**
     * Call a Python module function
     */
    async call<T>(module: string, method: string, args: Record<string, unknown>): Promise<PythonCallResult<T>> {
        return new Promise((resolve) => {
            const script = `
import sys
import json
sys.path.insert(0, '${this.modulePath}')

try:
    from ${module} import ${method}
    result = ${method}(**json.loads('''${JSON.stringify(args)}'''))
    print(json.dumps({"success": True, "data": result}))
except Exception as e:
    print(json.dumps({"success": False, "error": str(e)}))
`;

            const proc = spawn(this.pythonPath, ['-c', script]);
            let stdout = '';
            let stderr = '';

            proc.stdout.on('data', (data) => {
                stdout += data.toString();
            });

            proc.stderr.on('data', (data) => {
                stderr += data.toString();
            });

            proc.on('close', (code) => {
                if (code !== 0 || stderr) {
                    logger.warn('Python call warning', { module, method, stderr });
                }

                try {
                    const result = JSON.parse(stdout.trim());
                    resolve(result);
                } catch {
                    resolve({
                        success: false,
                        error: `Failed to parse Python output: ${stdout || stderr}`
                    });
                }
            });

            proc.on('error', (error) => {
                resolve({
                    success: false,
                    error: `Failed to spawn Python: ${error.message}`
                });
            });
        });
    }

    /**
     * Run static analysis on a file
     */
    async analyze(request: AnalysisRequest): Promise<PythonCallResult<Finding[]>> {
        return this.call<Finding[]>('analyzers.analyzer', 'analyze', { ...request });
    }

    /**
     * Generate a fix for a finding
     */
    async generateFix(request: FixRequest): Promise<PythonCallResult<Patch>> {
        return this.call<Patch>('fixers.fix_generator', 'generate_fix', { ...request, finding: { ...request.finding } });
    }

    /**
     * Apply a code transformation
     */
    async transform(request: TransformRequest): Promise<PythonCallResult<string>> {
        return this.call<string>('transformers.ast_transformer', 'transform', { ...request });
    }

    /**
     * Run security hardening analysis
     */
    async analyzeSecurityHardening(filePath: string): Promise<PythonCallResult<Finding[]>> {
        return this.call<Finding[]>('security.security_hardening', 'analyze', { file: filePath });
    }

    /**
     * Generate security hardening patches
     */
    async generateSecurityFixes(findings: Finding[]): Promise<PythonCallResult<Patch[]>> {
        return this.call<Patch[]>('security.security_hardening', 'generate_fixes', { findings });
    }

    /**
     * Health check - verify Python is available and modules load
     */
    async healthCheck(): Promise<boolean> {
        const result = await this.call<boolean>('analyzers.analyzer', 'health_check', {});
        return result.success && result.data === true;
    }
}

// Singleton instance
let bridgeInstance: PythonBridge | null = null;

export function getPythonBridge(): PythonBridge {
    if (!bridgeInstance) {
        bridgeInstance = new PythonBridge();
    }
    return bridgeInstance;
}
