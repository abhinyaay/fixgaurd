/**
 * Environment Detector - Deterministic detection of programming environment
 * 
 * Detects:
 * - Programming languages
 * - Frameworks
 * - Build systems
 * - Runtimes
 * - Test frameworks
 * 
 * Detection is based ONLY on:
 * - File extensions
 * - Manifest files
 * - Build configuration files
 * 
 * AI MUST NEVER GUESS THE ENVIRONMENT
 */

import * as fs from 'fs';
import * as path from 'path';
import { findFiles } from '../core/walk';
import { logger } from '../logging/logger';

export interface Environment {
    languages: string[];
    frameworks: string[];
    buildSystems: string[];
    testFrameworks: string[];
    packageManagers: string[];
    runtimes: string[];
    apiLayers: string[];
}

interface LanguageSignature {
    extensions: string[];
    manifests: string[];
    configFiles: string[];
}

interface FrameworkSignature {
    language: string;
    patterns: string[];
    dependencies?: string[];
    configFiles?: string[];
}

// Language detection signatures
const LANGUAGE_SIGNATURES: Record<string, LanguageSignature> = {
    typescript: {
        extensions: ['.ts', '.tsx'],
        manifests: [],
        configFiles: ['tsconfig.json']
    },
    javascript: {
        extensions: ['.js', '.jsx', '.mjs', '.cjs'],
        manifests: ['package.json'],
        configFiles: []
    },
    python: {
        extensions: ['.py', '.pyw'],
        manifests: ['pyproject.toml', 'setup.py', 'requirements.txt', 'Pipfile'],
        configFiles: ['pytest.ini', 'tox.ini', '.python-version']
    },
    rust: {
        extensions: ['.rs'],
        manifests: ['Cargo.toml'],
        configFiles: []
    },
    go: {
        extensions: ['.go'],
        manifests: ['go.mod', 'go.sum'],
        configFiles: []
    },
    java: {
        extensions: ['.java'],
        manifests: ['pom.xml', 'build.gradle', 'build.gradle.kts'],
        configFiles: []
    },
    csharp: {
        extensions: ['.cs'],
        manifests: ['*.csproj', '*.sln'],
        configFiles: []
    },
    ruby: {
        extensions: ['.rb'],
        manifests: ['Gemfile', 'gemspec'],
        configFiles: ['.ruby-version']
    },
    php: {
        extensions: ['.php'],
        manifests: ['composer.json'],
        configFiles: []
    },
    swift: {
        extensions: ['.swift'],
        manifests: ['Package.swift'],
        configFiles: []
    },
    kotlin: {
        extensions: ['.kt', '.kts'],
        manifests: ['build.gradle.kts'],
        configFiles: []
    },
    shell: {
        extensions: ['.sh', '.bash'],
        manifests: [],
        configFiles: []
    }
};

// Framework detection patterns
const FRAMEWORK_SIGNATURES: FrameworkSignature[] = [
    // JavaScript/TypeScript
    { language: 'typescript', patterns: ['next.config.*'], dependencies: ['next'] },
    { language: 'typescript', patterns: [], dependencies: ['react'], configFiles: [] },
    { language: 'typescript', patterns: ['angular.json'], dependencies: ['@angular/core'] },
    { language: 'typescript', patterns: ['vue.config.*'], dependencies: ['vue'] },
    { language: 'javascript', patterns: [], dependencies: ['express'] },
    { language: 'javascript', patterns: [], dependencies: ['fastify'] },
    { language: 'javascript', patterns: [], dependencies: ['koa'] },
    { language: 'javascript', patterns: [], dependencies: ['@nestjs/core'] },

    // Python
    { language: 'python', patterns: ['manage.py', 'settings.py'], dependencies: ['django'] },
    { language: 'python', patterns: [], dependencies: ['flask'] },
    { language: 'python', patterns: [], dependencies: ['fastapi'] },
    { language: 'python', patterns: [], dependencies: ['starlette'] },

    // Ruby
    { language: 'ruby', patterns: ['config.ru', 'Rakefile'], dependencies: ['rails'] },
    { language: 'ruby', patterns: [], dependencies: ['sinatra'] },

    // Go
    { language: 'go', patterns: [], dependencies: ['github.com/gin-gonic/gin'] },
    { language: 'go', patterns: [], dependencies: ['github.com/labstack/echo'] },
];

// Directories never worth globbing through
export const IGNORE_GLOBS = [
    '**/node_modules/**', '**/dist/**', '**/build/**', '**/.git/**', '**/.fixguard/**',
    '**/coverage/**', '**/.venv/**', '**/venv/**', '**/__pycache__/**', '**/target/**', '**/vendor/**'
];

const JS_LANGUAGES = ['javascript', 'typescript'];

// Test framework patterns
const TEST_FRAMEWORK_PATTERNS: Record<string, string[]> = {
    jest: ['jest.config.*', 'package.json'],
    mocha: ['.mocharc.*', 'package.json'],
    vitest: ['vitest.config.*', 'package.json'],
    pytest: ['pytest.ini', 'pyproject.toml', 'conftest.py'],
    unittest: ['test_*.py'],
    rspec: ['spec/**/*_spec.rb', '.rspec'],
    junit: ['**/src/test/java/**'],
    gotest: ['*_test.go'],
    rusttest: ['tests/*.rs']
};

/**
 * Detect the programming environment for a given path
 */
export async function detectEnvironment(targetPath: string): Promise<Environment> {
    const environment: Environment = {
        languages: [],
        frameworks: [],
        buildSystems: [],
        testFrameworks: [],
        packageManagers: [],
        runtimes: [],
        apiLayers: []
    };

    const resolved = path.resolve(targetPath);

    if (!fs.existsSync(resolved)) {
        throw new Error(`Path does not exist: ${resolved}`);
    }

    const stats = fs.statSync(resolved);
    const isDirectory = stats.isDirectory();
    if (!isDirectory) {
        // Single file: language from its extension, project info from its directory
        environment.languages = await detectLanguages(resolved, false);
    }
    const absolutePath = isDirectory ? resolved : path.dirname(resolved);

    // Detect languages
    if (isDirectory) {
        environment.languages = await detectLanguages(absolutePath, true);
    }
    logger.debug('Languages detected', { languages: environment.languages });

    // Detect frameworks
    environment.frameworks = await detectFrameworks(absolutePath, environment.languages);
    logger.debug('Frameworks detected', { frameworks: environment.frameworks });

    // Detect build systems
    environment.buildSystems = await detectBuildSystems(absolutePath);
    logger.debug('Build systems detected', { buildSystems: environment.buildSystems });

    // Detect test frameworks
    environment.testFrameworks = await detectTestFrameworks(absolutePath);
    logger.debug('Test frameworks detected', { testFrameworks: environment.testFrameworks });

    // Detect package managers
    environment.packageManagers = await detectPackageManagers(absolutePath);
    logger.debug('Package managers detected', { packageManagers: environment.packageManagers });

    // Detect API layers
    environment.apiLayers = await detectApiLayers(absolutePath, environment.frameworks);
    logger.debug('API layers detected', { apiLayers: environment.apiLayers });

    return environment;
}

async function detectLanguages(basePath: string, isDirectory: boolean): Promise<string[]> {
    const detected = new Set<string>();

    if (!isDirectory) {
        // Single file - detect by extension
        const ext = path.extname(basePath);
        for (const [lang, sig] of Object.entries(LANGUAGE_SIGNATURES)) {
            if (sig.extensions.includes(ext)) {
                detected.add(lang);
            }
        }
        return Array.from(detected);
    }

    // Directory - scan for file extensions and manifests
    for (const [lang, sig] of Object.entries(LANGUAGE_SIGNATURES)) {
        // Check for manifest files
        for (const manifest of sig.manifests) {
            const manifestPath = path.join(basePath, manifest);
            if (fs.existsSync(manifestPath)) {
                detected.add(lang);
            }
        }

        // Check for config files
        for (const configFile of sig.configFiles) {
            const configPath = path.join(basePath, configFile);
            if (fs.existsSync(configPath)) {
                detected.add(lang);
            }
        }

        // Check for file extensions (limited scan)
        for (const ext of sig.extensions) {
            const files = findFiles(`**/*${ext}`, { cwd: basePath, maxDepth: 6, limit: 1 });
            if (files.length > 0) {
                detected.add(lang);
                break;
            }
        }
    }

    return Array.from(detected);
}

async function detectFrameworks(basePath: string, languages: string[]): Promise<string[]> {
    const detected = new Set<string>();

    const jsDeps = readPackageDependencies(basePath);
    const pythonDeps = readPythonDependencies(basePath);

    for (const sig of FRAMEWORK_SIGNATURES) {
        const isJs = JS_LANGUAGES.includes(sig.language);
        const languageMatches = isJs
            ? languages.some(l => JS_LANGUAGES.includes(l))
            : languages.includes(sig.language);
        if (!languageMatches) continue;

        // Check patterns
        for (const pattern of sig.patterns) {
            const files = findFiles(pattern, { cwd: basePath, maxDepth: 2, limit: 1 });
            if (files.length > 0 && sig.dependencies) {
                detected.add(sig.dependencies[0]);
            }
        }

        // Check declared dependencies
        for (const dep of sig.dependencies || []) {
            if (isJs && jsDeps.has(dep)) detected.add(dep);
            if (sig.language === 'python' && pythonDeps.has(dep)) detected.add(dep);
        }
    }

    return Array.from(detected);
}

function readPackageDependencies(basePath: string): Set<string> {
    const packagePath = path.join(basePath, 'package.json');
    if (!fs.existsSync(packagePath)) return new Set();
    try {
        const pkg = JSON.parse(fs.readFileSync(packagePath, 'utf-8'));
        return new Set(Object.keys({ ...pkg.dependencies, ...pkg.devDependencies, ...pkg.peerDependencies }));
    } catch {
        return new Set();
    }
}

/** Dependency names from requirements*.txt, pyproject.toml and Pipfile (lower-cased). */
export function readPythonDependencies(basePath: string): Set<string> {
    const deps = new Set<string>();
    const files = ['requirements.txt', 'requirements-dev.txt', 'pyproject.toml', 'Pipfile', 'setup.py'];
    for (const file of files) {
        const filePath = path.join(basePath, file);
        if (!fs.existsSync(filePath)) continue;
        const text = fs.readFileSync(filePath, 'utf-8');
        for (const match of text.matchAll(/^\s*["']?([A-Za-z0-9_.-]+)\s*(?:\[[^\]]*\])?\s*(?:[<>=!~;"',]|$)/gm)) {
            deps.add(match[1].toLowerCase());
        }
    }
    return deps;
}

async function detectBuildSystems(basePath: string): Promise<string[]> {
    const detected = new Set<string>();

    const buildSystemFiles: Record<string, string[]> = {
        npm: ['package.json'],
        yarn: ['yarn.lock'],
        pnpm: ['pnpm-lock.yaml'],
        webpack: ['webpack.config.js', 'webpack.config.ts'],
        vite: ['vite.config.js', 'vite.config.ts'],
        esbuild: ['esbuild.config.js'],
        cargo: ['Cargo.toml'],
        maven: ['pom.xml'],
        gradle: ['build.gradle', 'build.gradle.kts'],
        make: ['Makefile'],
        cmake: ['CMakeLists.txt'],
        pip: ['requirements.txt', 'setup.py'],
        poetry: ['pyproject.toml']
    };

    for (const [buildSystem, files] of Object.entries(buildSystemFiles)) {
        for (const file of files) {
            if (fs.existsSync(path.join(basePath, file))) {
                detected.add(buildSystem);
                break;
            }
        }
    }

    return Array.from(detected);
}

async function detectTestFrameworks(basePath: string): Promise<string[]> {
    const detected = new Set<string>();

    for (const [framework, patterns] of Object.entries(TEST_FRAMEWORK_PATTERNS)) {
        for (const pattern of patterns) {
            if (pattern === 'package.json') {
                // Check package.json dependencies
                const pkgPath = path.join(basePath, 'package.json');
                if (fs.existsSync(pkgPath)) {
                    try {
                        const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf-8'));
                        const allDeps = { ...pkg.dependencies, ...pkg.devDependencies };
                        if (allDeps[framework]) {
                            detected.add(framework);
                        }
                    } catch {
                        // Ignore
                    }
                }
            } else {
                const files = findFiles(pattern, { cwd: basePath, maxDepth: 5, limit: 1 });
                if (files.length > 0) {
                    detected.add(framework);
                    break;
                }
            }
        }
    }

    return Array.from(detected);
}

async function detectPackageManagers(basePath: string): Promise<string[]> {
    const detected = new Set<string>();

    const lockFiles: Record<string, string> = {
        'package-lock.json': 'npm',
        'yarn.lock': 'yarn',
        'pnpm-lock.yaml': 'pnpm',
        'Pipfile.lock': 'pipenv',
        'poetry.lock': 'poetry',
        'Gemfile.lock': 'bundler',
        'Cargo.lock': 'cargo',
        'go.sum': 'go'
    };

    for (const [lockFile, manager] of Object.entries(lockFiles)) {
        if (fs.existsSync(path.join(basePath, lockFile))) {
            detected.add(manager);
        }
    }

    return Array.from(detected);
}

async function detectApiLayers(basePath: string, frameworks: string[]): Promise<string[]> {
    const detected = new Set<string>();

    // GraphQL detection
    const gqlFiles = findFiles('**/*.{graphql,gql}', { cwd: basePath, maxDepth: 5, limit: 1 });
    if (gqlFiles.length > 0) {
        detected.add('graphql');
    }

    // Check for GraphQL dependencies
    const pkgPath = path.join(basePath, 'package.json');
    if (fs.existsSync(pkgPath)) {
        try {
            const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf-8'));
            const allDeps = { ...pkg.dependencies, ...pkg.devDependencies };
            if (allDeps['graphql'] || allDeps['apollo-server'] || allDeps['@apollo/server']) {
                detected.add('graphql');
            }
            if (allDeps['grpc'] || allDeps['@grpc/grpc-js']) {
                detected.add('grpc');
            }
        } catch {
            // Ignore
        }
    }

    // REST is assumed for most web frameworks
    const restFrameworks = ['express', 'fastify', 'koa', 'flask', 'fastapi', 'django'];
    if (frameworks.some(f => restFrameworks.includes(f))) {
        detected.add('rest');
    }

    return Array.from(detected);
}
