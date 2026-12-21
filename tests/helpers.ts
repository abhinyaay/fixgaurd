import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';

export function tempProject(files: Record<string, string>): string {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fixguard-test-'));
    for (const [name, content] of Object.entries(files)) {
        const file = path.join(dir, name);
        fs.mkdirSync(path.dirname(file), { recursive: true });
        fs.writeFileSync(file, content);
    }
    return dir;
}

export function cleanup(dir: string): void {
    fs.rmSync(dir, { recursive: true, force: true });
}
