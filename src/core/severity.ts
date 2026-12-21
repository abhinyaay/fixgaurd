/**
 * Severity helpers shared by the scanner, decision engine and reporters.
 */

export type Severity = 'info' | 'warning' | 'error' | 'critical';

export const SEVERITIES: Severity[] = ['info', 'warning', 'error', 'critical'];

const RANK: Record<Severity, number> = { info: 0, warning: 1, error: 2, critical: 3 };

export function severityRank(severity: string): number {
    return RANK[severity as Severity] ?? 0;
}

/** True when `severity` is at least as severe as `threshold`. */
export function meetsThreshold(severity: string, threshold: Severity | 'none'): boolean {
    if (threshold === 'none') return false;
    return severityRank(severity) >= RANK[threshold];
}

export function parseSeverity(value: string): Severity | 'none' {
    const normalized = value.trim().toLowerCase();
    if (normalized === 'none' || normalized === 'never') return 'none';
    if (normalized === 'high') return 'error';
    if (normalized === 'medium' || normalized === 'moderate') return 'warning';
    if (normalized === 'low') return 'info';
    if ((SEVERITIES as string[]).includes(normalized)) return normalized as Severity;
    throw new Error(`Unknown severity: ${value}. Valid values: ${SEVERITIES.join(', ')}, none`);
}
