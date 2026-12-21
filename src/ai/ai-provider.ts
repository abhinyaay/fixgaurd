/**
 * AI Provider Interface - Abstract AI integration for FixGuard
 * 
 * Supports multiple AI providers:
 * - Ollama (local, free, default)
 * - OpenAI (API key required)
 * - Anthropic (API key required)
 * - Groq (API key required, free tier)
 */

import { Finding, Patch } from '../bridge/bridge';

export interface TestFailure {
    testName: string;
    file: string;
    error: string;
    expected?: string;
    actual?: string;
    stackTrace?: string;
}

export interface AIProviderConfig {
    provider: 'ollama' | 'openai' | 'anthropic' | 'groq';
    /** Empty string = provider default */
    model: string;
    apiKey?: string;
    baseUrl?: string;
}

export interface GeneratedTest {
    code: string;
    testFramework: string;
    targetFile: string;
    description: string;
}

export interface AIProvider {
    /**
     * Generate test cases for a finding
     */
    generateTests(finding: Finding, sourceCode: string, testFramework: string): Promise<GeneratedTest[]>;

    /**
     * Generate a fix for a failing test. The returned patch carries the full
     * new file content in `newContent`.
     */
    generateFix(failure: TestFailure, sourceCode: string, context?: FixContext): Promise<Patch | null>;

    /**
     * Check if the provider is available
     */
    isAvailable(): Promise<boolean>;
}

export type ProviderName = 'ollama' | 'openai' | 'anthropic' | 'groq';

export const PROVIDERS: ProviderName[] = ['ollama', 'openai', 'anthropic', 'groq'];

/** Default model per provider (used when --model is not given). */
export const DEFAULT_MODELS: Record<ProviderName, string> = {
    ollama: 'codellama',
    openai: 'gpt-4o-mini',
    anthropic: 'claude-sonnet-5-6',
    groq: 'llama-3.3-70b-versatile'
};

/** Environment variable holding each provider's API key. */
export const API_KEY_ENV: Record<ProviderName, string | null> = {
    ollama: null,
    openai: 'OPENAI_API_KEY',
    anthropic: 'ANTHROPIC_API_KEY',
    groq: 'GROQ_API_KEY'
};

export function parseProvider(value: string): ProviderName {
    const normalized = value.toLowerCase() as ProviderName;
    if (!PROVIDERS.includes(normalized)) {
        throw new Error(`Unknown AI provider: ${value}. Valid providers: ${PROVIDERS.join(', ')}`);
    }
    return normalized;
}

/** Extra context for a fix request */
export interface FixContext {
    /** Path of the source file the AI should rewrite */
    sourceFile: string;
    /** Content of the failing test file, if different from the source */
    testCode?: string;
}

const REQUEST_TIMEOUT_MS = 5 * 60 * 1000;

/**
 * Create an AI provider based on configuration
 */
export function createAIProvider(config: AIProviderConfig): AIProvider {
    const provider = parseProvider(config.provider);
    const resolved: AIProviderConfig = {
        ...config,
        provider,
        model: config.model || DEFAULT_MODELS[provider],
        apiKey: config.apiKey || (API_KEY_ENV[provider] ? process.env[API_KEY_ENV[provider] as string] : undefined)
    };
    switch (provider) {
        case 'ollama':
            return new OllamaProvider(resolved);
        case 'openai':
            return new OpenAIProvider(resolved);
        case 'anthropic':
            return new AnthropicProvider(resolved);
        case 'groq':
            return new GroqProvider(resolved);
    }
}

/** Pull the code out of a model reply (fenced block if present). */
export function extractCode(response: string): string {
    const fences = [...response.matchAll(/```[\w+-]*[^\n]*\n([\s\S]*?)```/g)];
    if (fences.length > 0) {
        // The longest block is almost always the full file
        return fences.map(m => m[1]).sort((a, b) => b.length - a.length)[0].replace(/\s+$/, '') + '\n';
    }
    return response.trim() ? response.trim() + '\n' : '';
}

export function buildTestGenerationPrompt(finding: Finding, sourceCode: string, testFramework: string): string {
    return `You are a test generation expert. Write a ${testFramework} test for the following code issue.

ISSUE:
- Rule: ${finding.rule}
- Message: ${finding.message}
- Line: ${finding.line}
- Severity: ${finding.severity}

SOURCE CODE (${finding.file || 'unknown file'}):
\`\`\`
${sourceCode}
\`\`\`

The test must:
1. Fail with the current buggy code
2. Pass once the bug is fixed
3. Be minimal and focused on this specific issue

Return ONLY the test code in a single fenced code block.`;
}

export function buildFixPrompt(failure: TestFailure, sourceCode: string, context?: FixContext): string {
    return `You are fixing a bug so that a failing test passes.

FAILING TEST: ${failure.testName}
TEST FILE: ${failure.file}
ERROR:
${failure.error.slice(0, 4000)}
${failure.expected ? `EXPECTED: ${failure.expected}\n` : ''}${failure.actual ? `ACTUAL: ${failure.actual}\n` : ''}${context?.testCode ? `
TEST CODE:
\`\`\`
${context.testCode}
\`\`\`
` : ''}
SOURCE FILE TO FIX (${context?.sourceFile || failure.file}):
\`\`\`
${sourceCode}
\`\`\`

Rules:
- Fix the source file, not the test.
- Make the smallest change that makes the test pass without breaking other behaviour.
- Return the COMPLETE updated source file (every line, not a snippet or diff) in a single fenced code block, with no explanation.`;
}

/**
 * Reject replies that are clearly not a full file (e.g. a 3-line snippet
 * for a 200-line module), which would otherwise destroy the source file.
 */
export function looksLikeFullFile(original: string, candidate: string): boolean {
    if (!candidate.trim()) return false;
    const originalLines = original.split('\n').length;
    const candidateLines = candidate.split('\n').length;
    if (originalLines >= 20 && candidateLines < originalLines * 0.5) return false;
    return candidate.length >= original.length * 0.4;
}

/**
 * Shared logic: providers only implement `chat` and `isAvailable`.
 */
abstract class BaseProvider implements AIProvider {
    protected model: string;
    protected confidence = 0.7;

    constructor(config: AIProviderConfig) {
        this.model = config.model;
    }

    abstract isAvailable(): Promise<boolean>;
    protected abstract chat(prompt: string): Promise<string>;

    async generateTests(finding: Finding, sourceCode: string, testFramework: string): Promise<GeneratedTest[]> {
        const response = await this.chat(buildTestGenerationPrompt(finding, sourceCode, testFramework));
        const code = extractCode(response);
        return code ? [{ code, testFramework, targetFile: finding.file || '', description: 'AI-generated test' }] : [];
    }

    async generateFix(failure: TestFailure, sourceCode: string, context?: FixContext): Promise<Patch | null> {
        const response = await this.chat(buildFixPrompt(failure, sourceCode, context));
        const code = extractCode(response);
        if (!code || !looksLikeFullFile(sourceCode, code) || code === sourceCode) return null;
        return {
            file: context?.sourceFile || failure.file,
            diff: '',
            newContent: code,
            confidence: this.confidence,
            description: `AI-generated fix for "${failure.testName}"`
        };
    }

    protected async post(url: string, headers: Record<string, string>, body: unknown): Promise<any> {
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
        try {
            const response = await fetch(url, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json', ...headers },
                body: JSON.stringify(body),
                signal: controller.signal
            });
            if (!response.ok) {
                const detail = await response.text().catch(() => '');
                throw new Error(`${this.constructor.name.replace('Provider', '')} API error ${response.status}: ${detail.slice(0, 300) || response.statusText}`);
            }
            return await response.json();
        } finally {
            clearTimeout(timer);
        }
    }
}

/**
 * Ollama Provider - Local, free AI
 */
export class OllamaProvider extends BaseProvider {
    private baseUrl: string;

    constructor(config: AIProviderConfig) {
        super({ ...config, model: config.model || DEFAULT_MODELS.ollama });
        const host = config.baseUrl || process.env.OLLAMA_HOST || 'http://localhost:11434';
        this.baseUrl = (host.startsWith('http') ? host : `http://${host}`).replace(/\/$/, '');
    }

    async isAvailable(): Promise<boolean> {
        try {
            const response = await fetch(`${this.baseUrl}/api/tags`);
            if (!response.ok) return false;
            const data = await response.json() as { models?: Array<{ name: string }> };
            const names = (data.models || []).map(m => m.name);
            // "codellama" matches "codellama:latest"
            return names.length === 0 || names.some(n => n === this.model || n.split(':')[0] === this.model.split(':')[0]);
        } catch {
            return false;
        }
    }

    protected async chat(prompt: string): Promise<string> {
        const data = await this.post(`${this.baseUrl}/api/generate`, {}, {
            model: this.model,
            prompt,
            stream: false,
            options: { temperature: 0.1 }
        }) as { response: string };
        return data.response || '';
    }
}

/**
 * OpenAI Provider (and any OpenAI-compatible endpoint via baseUrl)
 */
export class OpenAIProvider extends BaseProvider {
    private apiKey: string;
    private baseUrl: string;

    constructor(config: AIProviderConfig) {
        super({ ...config, model: config.model || DEFAULT_MODELS.openai });
        if (!config.apiKey) {
            throw new Error('OpenAI API key required. Set OPENAI_API_KEY environment variable.');
        }
        this.apiKey = config.apiKey;
        this.baseUrl = (config.baseUrl || 'https://api.openai.com/v1').replace(/\/$/, '');
        this.confidence = 0.8;
    }

    async isAvailable(): Promise<boolean> {
        return !!this.apiKey;
    }

    protected async chat(prompt: string): Promise<string> {
        const data = await this.post(`${this.baseUrl}/chat/completions`, { Authorization: `Bearer ${this.apiKey}` }, {
            model: this.model,
            messages: [{ role: 'user', content: prompt }],
            temperature: 0.1
        }) as { choices: Array<{ message: { content: string } }> };
        return data.choices?.[0]?.message?.content || '';
    }
}

/**
 * Anthropic Provider - Claude models
 */
export class AnthropicProvider extends BaseProvider {
    private apiKey: string;

    constructor(config: AIProviderConfig) {
        super({ ...config, model: config.model || DEFAULT_MODELS.anthropic });
        if (!config.apiKey) {
            throw new Error('Anthropic API key required. Set ANTHROPIC_API_KEY environment variable.');
        }
        this.apiKey = config.apiKey;
        this.confidence = 0.85;
    }

    async isAvailable(): Promise<boolean> {
        return !!this.apiKey;
    }

    protected async chat(prompt: string): Promise<string> {
        const data = await this.post('https://api.anthropic.com/v1/messages', {
            'x-api-key': this.apiKey,
            'anthropic-version': '2023-06-01'
        }, {
            model: this.model,
            max_tokens: 16000,
            messages: [{ role: 'user', content: prompt }]
        }) as { content: Array<{ type: string; text?: string }> };
        return (data.content || []).filter(b => b.type === 'text').map(b => b.text || '').join('');
    }
}

/**
 * Groq Provider - Fast inference with a free tier
 */
export class GroqProvider extends BaseProvider {
    private apiKey: string;

    constructor(config: AIProviderConfig) {
        super({ ...config, model: config.model || DEFAULT_MODELS.groq });
        if (!config.apiKey) {
            throw new Error('Groq API key required. Set GROQ_API_KEY environment variable.');
        }
        this.apiKey = config.apiKey;
        this.confidence = 0.75;
    }

    async isAvailable(): Promise<boolean> {
        return !!this.apiKey;
    }

    protected async chat(prompt: string): Promise<string> {
        const data = await this.post('https://api.groq.com/openai/v1/chat/completions', { Authorization: `Bearer ${this.apiKey}` }, {
            model: this.model,
            messages: [{ role: 'user', content: prompt }],
            temperature: 0.1
        }) as { choices: Array<{ message: { content: string } }> };
        return data.choices?.[0]?.message?.content || '';
    }
}

/**
 * Get setup instructions for an AI provider
 */
export function getSetupInstructions(provider: string): string {
    const instructions: Record<string, string> = {
        ollama: `
┌─────────────────────────────────────────────────────────────┐
│  OPTION 1: Ollama (Local, Free) - RECOMMENDED              │
├─────────────────────────────────────────────────────────────┤
│                                                             │
│  # Step 1: Install Ollama                                   │
│  curl -fsSL https://ollama.com/install.sh | sh              │
│                                                             │
│  # Step 2: Start the Ollama server                          │
│  ollama serve                                               │
│                                                             │
│  # Step 3: Pull a model (one-time, ~4GB download)           │
│  ollama pull codellama   (or: qwen2.5-coder)                │
│                                                             │
│  # Step 4: Retry the command                                │
│  fixguard heal .                                            │
│                                                             │
└─────────────────────────────────────────────────────────────┘`,

        openai: `
┌─────────────────────────────────────────────────────────────┐
│  OPTION 2: OpenAI (Cloud, Paid)                             │
├─────────────────────────────────────────────────────────────┤
│                                                             │
│  # Step 1: Get API key from https://platform.openai.com    │
│                                                             │
│  # Step 2: Set environment variable                         │
│  export OPENAI_API_KEY=sk-your-key-here                     │
│                                                             │
│  # Step 3: Run with OpenAI provider                         │
│  fixguard heal . --ai-provider=openai                       │
│                                                             │
└─────────────────────────────────────────────────────────────┘`,

        groq: `
┌─────────────────────────────────────────────────────────────┐
│  OPTION 3: Groq (Cloud, Free Tier) - FAST!                  │
├─────────────────────────────────────────────────────────────┤
│                                                             │
│  # Step 1: Get FREE API key from https://console.groq.com  │
│                                                             │
│  # Step 2: Set environment variable                         │
│  export GROQ_API_KEY=gsk-your-key-here                      │
│                                                             │
│  # Step 3: Run with Groq provider                           │
│  fixguard heal . --ai-provider=groq                         │
│                                                             │
│  💡 Groq offers free tier with very fast inference!         │
│                                                             │
└─────────────────────────────────────────────────────────────┘`,

        anthropic: `
┌─────────────────────────────────────────────────────────────┐
│  OPTION 4: Anthropic Claude (Cloud, Paid)                   │
├─────────────────────────────────────────────────────────────┤
│                                                             │
│  # Step 1: Get API key from https://console.anthropic.com  │
│                                                             │
│  # Step 2: Set environment variable                         │
│  export ANTHROPIC_API_KEY=sk-ant-your-key-here              │
│                                                             │
│  # Step 3: Run with Anthropic provider                      │
│  fixguard heal . --ai-provider=anthropic                    │
│                                                             │
└─────────────────────────────────────────────────────────────┘`
    };

    return instructions[provider] || instructions.ollama;
}

/**
 * Get all setup options for display
 */
export function getAllSetupInstructions(): string {
    return `
To use the heal command, you need an AI provider:

${getSetupInstructions('ollama')}

${getSetupInstructions('groq')}

${getSetupInstructions('openai')}

${getSetupInstructions('anthropic')}

💡 Tip: Ollama (local) or Groq (cloud) are recommended for free usage!
`;
}
