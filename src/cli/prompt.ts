/**
 * Small interactive helpers (confirmation prompts, coloured diffs).
 */

import * as readline from 'readline';
import chalk from 'chalk';

export type PatchAnswer = 'yes' | 'no' | 'all' | 'quit';

export function isInteractive(): boolean {
    return !!process.stdin.isTTY && !!process.stdout.isTTY && !process.env.CI;
}

export async function ask(question: string): Promise<string> {
    const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
    try {
        return await new Promise(resolve => rl.question(question, answer => resolve(answer.trim())));
    } finally {
        rl.close();
    }
}

export async function askPatch(): Promise<PatchAnswer> {
    const answer = (await ask(chalk.bold('   Apply this change? [y]es / [N]o / [a]ll / [q]uit: '))).toLowerCase();
    if (answer === 'y' || answer === 'yes') return 'yes';
    if (answer === 'a' || answer === 'all') return 'all';
    if (answer === 'q' || answer === 'quit') return 'quit';
    return 'no';
}

export function colorizeDiff(diff: string, indent = '   '): string {
    return diff
        .split('\n')
        .filter(line => line.length > 0)
        .map(line => {
            if (line.startsWith('+++') || line.startsWith('---')) return indent + chalk.bold(line);
            if (line.startsWith('@@')) return indent + chalk.cyan(line);
            if (line.startsWith('+')) return indent + chalk.green(line);
            if (line.startsWith('-')) return indent + chalk.red(line);
            return indent + chalk.gray(line);
        })
        .join('\n');
}
