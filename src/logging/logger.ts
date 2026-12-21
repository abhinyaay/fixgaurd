/**
 * Logger - Immutable run logging for FixGuard
 * 
 * Every action is logged with timestamps:
 * - Environment detection
 * - Security findings
 * - Tests generated
 * - Patches applied
 * - Verification results
 * - Rollbacks
 */

import * as fs from 'fs';
import * as path from 'path';
import { randomUUID } from 'crypto';

export type LogLevel = 'debug' | 'info' | 'warn' | 'error';

export interface LogEntry {
    timestamp: string;
    level: LogLevel;
    action: string;
    details?: Record<string, unknown>;
    runId?: string;
}

class FixGuardLogger {
    private runId: string | null = null;
    private logDir: string;
    private logEntries: LogEntry[] = [];
    private consoleEnabled: boolean = true;

    constructor() {
        this.logDir = path.join(process.cwd(), '.fixguard', 'logs');
    }

    /**
     * Start a new run - creates a new run ID and log file.
     * Logs are written to `<baseDir>/.fixguard/logs` (defaults to the cwd).
     */
    startRun(baseDir?: string): string {
        if (baseDir) {
            this.logDir = path.join(baseDir, '.fixguard', 'logs');
        }
        const newRunId = randomUUID();
        this.runId = newRunId;
        this.logEntries = [];


        this.info('Run started', { runId: newRunId });
        return newRunId;
    }

    /**
     * End the current run - writes log to file
     */
    endRun(): void {
        if (this.runId) {
            this.info('Run completed', { runId: this.runId });
            this.flushToFile();
            this.runId = null;
        }
    }

    /**
     * Directory where run logs are written
     */
    getLogDir(): string {
        return this.logDir;
    }

    /**
     * Get the current run ID
     */
    getRunId(): string | null {
        return this.runId;
    }

    /**
     * Set console output enabled/disabled
     */
    setConsoleEnabled(enabled: boolean): void {
        this.consoleEnabled = enabled;
    }

    /**
     * Log at debug level
     */
    debug(action: string, details?: Record<string, unknown>): void {
        this.log('debug', action, details);
    }

    /**
     * Log at info level
     */
    info(action: string, details?: Record<string, unknown>): void {
        this.log('info', action, details);
    }

    /**
     * Log at warn level
     */
    warn(action: string, details?: Record<string, unknown>): void {
        this.log('warn', action, details);
    }

    /**
     * Log at error level
     */
    error(action: string, details?: Record<string, unknown>): void {
        this.log('error', action, details);
    }

    /**
     * Log environment detection
     */
    logEnvironment(environment: Record<string, unknown>): void {
        this.info('Environment detected', environment);
    }

    /**
     * Log security findings
     */
    logSecurityFindings(findings: unknown[]): void {
        this.info('Security findings', { count: findings.length, findings });
    }

    /**
     * Log patch application
     */
    logPatchApplied(file: string, patchDescription: string): void {
        this.info('Patch applied', { file, description: patchDescription });
    }

    /**
     * Log verification result
     */
    logVerification(passed: boolean, details: Record<string, unknown>): void {
        this.info('Verification completed', { passed, ...details });
    }

    /**
     * Log rollback
     */
    logRollback(runId: string, success: boolean): void {
        this.info('Rollback executed', { targetRunId: runId, success });
    }

    /**
     * Get all entries for the current run
     */
    getRunEntries(): LogEntry[] {
        return [...this.logEntries];
    }

    private log(level: LogLevel, action: string, details?: Record<string, unknown>): void {
        const entry: LogEntry = {
            timestamp: new Date().toISOString(),
            level,
            action,
            details,
            runId: this.runId || undefined
        };

        this.logEntries.push(entry);

        if (this.consoleEnabled && process.env.FIXGUARD_DEBUG) {
            const levelColors: Record<LogLevel, string> = {
                debug: '\x1b[90m',
                info: '\x1b[36m',
                warn: '\x1b[33m',
                error: '\x1b[31m'
            };
            const reset = '\x1b[0m';
            console.log(`${levelColors[level]}[${level.toUpperCase()}]${reset} ${action}`, details || '');
        }
    }

    private flushToFile(): void {
        if (this.runId && this.logEntries.length > 0) {
            try {
                fs.mkdirSync(this.logDir, { recursive: true });
                const logPath = path.join(this.logDir, `${this.runId}.json`);
                fs.writeFileSync(logPath, JSON.stringify(this.logEntries, null, 2));
            } catch {
                // Logging must never break a run (e.g. read-only directory)
            }
        }
    }
}

// Export singleton logger
export const logger = new FixGuardLogger();
