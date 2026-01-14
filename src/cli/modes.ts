/**
 * Execution Modes - Defines how FixGuard behaves during analysis
 */

export enum ExecutionMode {
    /** Read-only analysis, no changes made */
    OBSERVE = 'observe',

    /** Low-risk auto-fixes only */
    SAFE_FIX = 'safe-fix',

    /** Proposals + explicit approval required */
    GUIDED_REFACTOR = 'guided-refactor',

    /** Strict, non-interactive, no auto-fix */
    CI = 'ci'
}

/**
 * Mode capabilities - what each mode is allowed to do
 */
export interface ModeCapabilities {
    canAutoFix: boolean;
    canRefactor: boolean;
    requiresApproval: boolean;
    isInteractive: boolean;
    failOnHighSeverity: boolean;
}

export const MODE_CAPABILITIES: Record<ExecutionMode, ModeCapabilities> = {
    [ExecutionMode.OBSERVE]: {
        canAutoFix: false,
        canRefactor: false,
        requiresApproval: false,
        isInteractive: true,
        failOnHighSeverity: false
    },
    [ExecutionMode.SAFE_FIX]: {
        canAutoFix: true,
        canRefactor: false,
        requiresApproval: false,
        isInteractive: true,
        failOnHighSeverity: false
    },
    [ExecutionMode.GUIDED_REFACTOR]: {
        canAutoFix: true,
        canRefactor: true,
        requiresApproval: true,
        isInteractive: true,
        failOnHighSeverity: false
    },
    [ExecutionMode.CI]: {
        canAutoFix: false,
        canRefactor: false,
        requiresApproval: false,
        isInteractive: false,
        failOnHighSeverity: true
    }
};

/**
 * Parse mode string to ExecutionMode enum
 */
export function parseMode(mode: string): ExecutionMode {
    const normalized = mode.toLowerCase().replace('_', '-');

    switch (normalized) {
        case 'observe':
            return ExecutionMode.OBSERVE;
        case 'safe-fix':
        case 'safefix':
            return ExecutionMode.SAFE_FIX;
        case 'guided-refactor':
        case 'guidedrefactor':
            return ExecutionMode.GUIDED_REFACTOR;
        case 'ci':
            return ExecutionMode.CI;
        default:
            throw new Error(`Unknown execution mode: ${mode}. Valid modes: observe, safe-fix, guided-refactor, ci`);
    }
}

/**
 * Get capabilities for a given mode
 */
export function getCapabilities(mode: ExecutionMode): ModeCapabilities {
    return MODE_CAPABILITIES[mode];
}
