/**
 * AI Provider Interface - Abstract AI integration for ProofFix
 * 
 * Supports multiple AI providers:
 * - Ollama (local, free, default)
 * - OpenAI (API key required)
 * - Anthropic (API key required)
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
     * Generate a fix for a failing test
     */
    generateFix(failure: TestFailure, sourceCode: string): Promise<Patch | null>;

    /**
     * Check if the provider is available
     */
    isAvailable(): Promise<boolean>;
}

/**
 * Create an AI provider based on configuration
 */
export function createAIProvider(config: AIProviderConfig): AIProvider {
    switch (config.provider) {
        case 'ollama':
            return new OllamaProvider(config);
        case 'openai':
            return new OpenAIProvider(config);
        case 'anthropic':
            return new AnthropicProvider(config);
        case 'groq':
            return new GroqProvider(config);
        default:
            throw new Error(`Unknown AI provider: ${config.provider}`);
    }
}

/**
 * Ollama Provider - Local, free AI
 */
export class OllamaProvider implements AIProvider {
    private baseUrl: string;
    private model: string;

    constructor(config: AIProviderConfig) {
        this.baseUrl = config.baseUrl || 'http://localhost:11434';
        this.model = config.model || 'codellama';
    }

    async isAvailable(): Promise<boolean> {
        try {
            const response = await fetch(`${this.baseUrl}/api/tags`);
            return response.ok;
        } catch {
            return false;
        }
    }

    async generateTests(finding: Finding, sourceCode: string, testFramework: string): Promise<GeneratedTest[]> {
        const prompt = this.buildTestGenerationPrompt(finding, sourceCode, testFramework);
        const response = await this.chat(prompt);
        return this.parseTestResponse(response, finding.file || '', testFramework);
    }

    async generateFix(failure: TestFailure, sourceCode: string): Promise<Patch | null> {
        const prompt = this.buildFixPrompt(failure, sourceCode);
        const response = await this.chat(prompt);
        return this.parseFixResponse(response, failure.file);
    }

    private async chat(prompt: string): Promise<string> {
        const response = await fetch(`${this.baseUrl}/api/generate`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                model: this.model,
                prompt,
                stream: false
            })
        });

        if (!response.ok) {
            throw new Error(`Ollama API error: ${response.statusText}`);
        }

        const data = await response.json() as { response: string };
        return data.response;
    }

    private buildTestGenerationPrompt(finding: Finding, sourceCode: string, testFramework: string): string {
        return `You are a test generation expert. Generate a test for the following code issue.

ISSUE:
- Rule: ${finding.rule}
- Message: ${finding.message}
- Line: ${finding.line}
- Severity: ${finding.severity}

SOURCE CODE:
\`\`\`
${sourceCode}
\`\`\`

TEST FRAMEWORK: ${testFramework}

Generate a test that:
1. Fails with the current buggy code
2. Will pass when the bug is fixed
3. Is minimal and focused on this specific issue

Return ONLY the test code, no explanations.`;
    }

    private buildFixPrompt(failure: TestFailure, sourceCode: string): string {
        return `You are a code fixing expert. Fix the following failing test.

TEST FAILURE:
- Test: ${failure.testName}
- Error: ${failure.error}
${failure.expected ? `- Expected: ${failure.expected}` : ''}
${failure.actual ? `- Actual: ${failure.actual}` : ''}

SOURCE CODE:
\`\`\`
${sourceCode}
\`\`\`

Generate a minimal fix that makes the test pass.
Return ONLY the fixed code, no explanations.`;
    }

    private parseTestResponse(response: string, file: string, testFramework: string): GeneratedTest[] {
        // Extract code block from response
        const codeMatch = response.match(/```(?:\w+)?\n([\s\S]*?)```/);
        const code = codeMatch ? codeMatch[1].trim() : response.trim();

        return [{
            code,
            testFramework,
            targetFile: file,
            description: 'AI-generated test'
        }];
    }

    private parseFixResponse(response: string, file: string): Patch | null {
        const codeMatch = response.match(/```(?:\w+)?\n([\s\S]*?)```/);
        const code = codeMatch ? codeMatch[1].trim() : response.trim();

        if (!code) return null;

        return {
            file,
            diff: code, // For AI fixes, we store the full replacement code
            confidence: 0.7,
            description: 'AI-generated fix'
        };
    }
}

/**
 * OpenAI Provider - GPT-4 and other models
 */
export class OpenAIProvider implements AIProvider {
    private apiKey: string;
    private model: string;
    private baseUrl: string;

    constructor(config: AIProviderConfig) {
        if (!config.apiKey) {
            throw new Error('OpenAI API key required. Set OPENAI_API_KEY environment variable.');
        }
        this.apiKey = config.apiKey;
        this.model = config.model || 'gpt-4';
        this.baseUrl = config.baseUrl || 'https://api.openai.com/v1';
    }

    async isAvailable(): Promise<boolean> {
        return !!this.apiKey;
    }

    async generateTests(finding: Finding, sourceCode: string, testFramework: string): Promise<GeneratedTest[]> {
        const response = await this.chat(
            this.buildTestPrompt(finding, sourceCode, testFramework)
        );
        return this.parseTestResponse(response, finding.file || '', testFramework);
    }

    async generateFix(failure: TestFailure, sourceCode: string): Promise<Patch | null> {
        const response = await this.chat(
            this.buildFixPrompt(failure, sourceCode)
        );
        return this.parseFixResponse(response, failure.file);
    }

    private async chat(prompt: string): Promise<string> {
        const response = await fetch(`${this.baseUrl}/chat/completions`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'Authorization': `Bearer ${this.apiKey}`
            },
            body: JSON.stringify({
                model: this.model,
                messages: [{ role: 'user', content: prompt }],
                temperature: 0.2
            })
        });

        if (!response.ok) {
            throw new Error(`OpenAI API error: ${response.statusText}`);
        }

        const data = await response.json() as { choices: Array<{ message: { content: string } }> };
        return data.choices[0]?.message?.content || '';
    }

    private buildTestPrompt(finding: Finding, sourceCode: string, testFramework: string): string {
        return `Generate a ${testFramework} test for this issue:
Rule: ${finding.rule}
Message: ${finding.message}
Line: ${finding.line}

Code:
${sourceCode}

Return only the test code.`;
    }

    private buildFixPrompt(failure: TestFailure, sourceCode: string): string {
        return `Fix this failing test:
Test: ${failure.testName}
Error: ${failure.error}

Code:
${sourceCode}

Return only the fixed code.`;
    }

    private parseTestResponse(response: string, file: string, testFramework: string): GeneratedTest[] {
        const codeMatch = response.match(/```(?:\w+)?\n([\s\S]*?)```/);
        const code = codeMatch ? codeMatch[1].trim() : response.trim();
        return [{ code, testFramework, targetFile: file, description: 'AI-generated test' }];
    }

    private parseFixResponse(response: string, file: string): Patch | null {
        const codeMatch = response.match(/```(?:\w+)?\n([\s\S]*?)```/);
        const code = codeMatch ? codeMatch[1].trim() : response.trim();
        if (!code) return null;
        return { file, diff: code, confidence: 0.8, description: 'AI-generated fix' };
    }
}

/**
 * Anthropic Provider - Claude models
 */
export class AnthropicProvider implements AIProvider {
    private apiKey: string;
    private model: string;

    constructor(config: AIProviderConfig) {
        if (!config.apiKey) {
            throw new Error('Anthropic API key required. Set ANTHROPIC_API_KEY environment variable.');
        }
        this.apiKey = config.apiKey;
        this.model = config.model || 'claude-3-sonnet-20240229';
    }

    async isAvailable(): Promise<boolean> {
        return !!this.apiKey;
    }

    async generateTests(finding: Finding, sourceCode: string, testFramework: string): Promise<GeneratedTest[]> {
        const response = await this.chat(`Generate a ${testFramework} test for: ${finding.message}\n\nCode:\n${sourceCode}`);
        const codeMatch = response.match(/```(?:\w+)?\n([\s\S]*?)```/);
        const code = codeMatch ? codeMatch[1].trim() : response.trim();
        return [{ code, testFramework, targetFile: finding.file || '', description: 'AI-generated test' }];
    }

    async generateFix(failure: TestFailure, sourceCode: string): Promise<Patch | null> {
        const response = await this.chat(`Fix this test failure: ${failure.error}\n\nCode:\n${sourceCode}`);
        const codeMatch = response.match(/```(?:\w+)?\n([\s\S]*?)```/);
        const code = codeMatch ? codeMatch[1].trim() : response.trim();
        if (!code) return null;
        return { file: failure.file, diff: code, confidence: 0.85, description: 'AI-generated fix' };
    }

    private async chat(prompt: string): Promise<string> {
        const response = await fetch('https://api.anthropic.com/v1/messages', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'x-api-key': this.apiKey,
                'anthropic-version': '2023-06-01'
            },
            body: JSON.stringify({
                model: this.model,
                max_tokens: 4096,
                messages: [{ role: 'user', content: prompt }]
            })
        });

        if (!response.ok) {
            throw new Error(`Anthropic API error: ${response.statusText}`);
        }

        const data = await response.json() as { content: Array<{ text: string }> };
        return data.content[0]?.text || '';
    }
}

/**
 * Groq Provider - Fast, free inference
 */
export class GroqProvider implements AIProvider {
    private apiKey: string;
    private model: string;

    constructor(config: AIProviderConfig) {
        if (!config.apiKey) {
            throw new Error('Groq API key required. Set GROQ_API_KEY environment variable.');
        }
        this.apiKey = config.apiKey;
        this.model = config.model || 'llama-3.1-70b-versatile';
    }

    async isAvailable(): Promise<boolean> {
        return !!this.apiKey;
    }

    async generateTests(finding: Finding, sourceCode: string, testFramework: string): Promise<GeneratedTest[]> {
        const response = await this.chat(`Generate a ${testFramework} test for: ${finding.message}\n\nCode:\n${sourceCode}`);
        const codeMatch = response.match(/```(?:\w+)?\n([\s\S]*?)```/);
        const code = codeMatch ? codeMatch[1].trim() : response.trim();
        return [{ code, testFramework, targetFile: finding.file || '', description: 'AI-generated test' }];
    }

    async generateFix(failure: TestFailure, sourceCode: string): Promise<Patch | null> {
        const response = await this.chat(`Fix: ${failure.error}\n\nCode:\n${sourceCode}`);
        const codeMatch = response.match(/```(?:\w+)?\n([\s\S]*?)```/);
        const code = codeMatch ? codeMatch[1].trim() : response.trim();
        if (!code) return null;
        return { file: failure.file, diff: code, confidence: 0.75, description: 'AI-generated fix' };
    }

    private async chat(prompt: string): Promise<string> {
        const response = await fetch('https://api.groq.com/openai/v1/chat/completions', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'Authorization': `Bearer ${this.apiKey}`
            },
            body: JSON.stringify({
                model: this.model,
                messages: [{ role: 'user', content: prompt }]
            })
        });

        if (!response.ok) {
            throw new Error(`Groq API error: ${response.statusText}`);
        }

        const data = await response.json() as { choices: Array<{ message: { content: string } }> };
        return data.choices[0]?.message?.content || '';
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
│  ollama pull codellama                                      │
│                                                             │
│  # Step 4: Retry the command                                │
│  prooffix heal .                                            │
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
│  prooffix heal . --ai-provider=openai                       │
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
│  prooffix heal . --ai-provider=groq                         │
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
│  prooffix heal . --ai-provider=anthropic                    │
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
