/**
 * Programmatic API
 */
export { runScan, analyzeTarget, ScanOptions, ScanResult } from './core/scanner';
export { runHealLoop, HealOptions, HealResult } from './core/heal';
export { applyProposals } from './core/apply';
export { generateReport, renderReport, ReportFormat } from './reporting/reporter';
export { rollback, listRollbackPoints } from './snapshots/rollback';
export { ExecutionMode, parseMode } from './cli/modes';
export { loadConfig, FixGuardConfig } from './config/config';
export { detectEnvironment, Environment } from './detection/detector';
export { Finding, Patch } from './bridge/bridge';
export { VERSION } from './version';
export { changedFiles } from './core/git';
export { createBaseline, readBaseline, writeBaseline, applyBaseline, BASELINE_FILENAME } from './core/baseline';
export { installHook, uninstallHook } from './cli/hook';
