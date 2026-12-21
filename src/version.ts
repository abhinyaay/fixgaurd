import * as fs from 'fs';
import * as path from 'path';

/** Package version, read from package.json so the CLI and reports never drift. */
export const VERSION: string = (() => {
    for (const candidate of [path.join(__dirname, '..', 'package.json'), path.join(__dirname, '..', '..', 'package.json')]) {
        try {
            const pkg = JSON.parse(fs.readFileSync(candidate, 'utf-8'));
            if (pkg.name === 'fixguard' && pkg.version) return String(pkg.version);
        } catch {
            // try next candidate
        }
    }
    return '0.0.0';
})();

export const HOMEPAGE = 'https://github.com/abhinyaay/fixgaurd';
