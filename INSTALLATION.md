# FixGuard Installation Guide

## Quick Install

```bash
npm install -g fixguard
```

Verify installation:
```bash
fixguard --version
```

---

## System Requirements

| Component | Requirement |
|-----------|-------------|
| Node.js | v18 or higher |
| npm | v9 or higher |
| Git | optional |
| Python | v3.8+ (required: runs the analysis layer) |

---

## Installation Methods

### Method 1: npm (Recommended)

```bash
# Install globally
npm install -g fixguard

# Verify
fixguard --help
```

### Method 2: From Source

```bash
# Clone repository
git clone https://github.com/abhinyaay/fixgaurd.git
cd fixgaurd

# Install dependencies
npm install

# Build
npm run build

# Link globally
npm link

# Verify
fixguard --version
```

### Method 3: npx (No Install)

```bash
# Run without installing
npx fixguard scan .
```

---

## AI Provider Setup (For `heal` Command)

The `heal` command requires an AI provider. Choose one:

### Option 1: Ollama (Local, Free) ⭐ Recommended

```bash
# Install Ollama
curl -fsSL https://ollama.com/install.sh | sh

# Start server (keep running in background)
ollama serve

# Pull model (one-time, ~4GB)
ollama pull codellama
```

**Verify Ollama is running:**
```bash
curl http://localhost:11434/api/tags
```

### Option 2: Groq (Cloud, Free Tier) ⭐ Fast

1. Get free API key: https://console.groq.com
2. Set environment variable:
```bash
export GROQ_API_KEY=gsk-your-key-here
```

### Option 3: OpenAI (Cloud, Paid)

1. Get API key: https://platform.openai.com
2. Set environment variable:
```bash
export OPENAI_API_KEY=sk-your-key-here
```

### Option 4: Anthropic (Cloud, Paid)

1. Get API key: https://console.anthropic.com
2. Set environment variable:
```bash
export ANTHROPIC_API_KEY=sk-ant-your-key-here
```

---

## Optional: Language-Specific Tools

FixGuard auto-detects these tools if installed:

### JavaScript/TypeScript

```bash
# ESLint (for linting)
npm install -g eslint

# In your project
npm install --save-dev eslint
npx eslint --init
```

### Python

```bash
# Ruff (fast linter)
pip install ruff

# Bandit (security scanner)
pip install bandit
```

---

## Verify Installation

Run this checklist:

```bash
# 0. Check everything at once
fixguard doctor .

# 1. Check FixGuard
fixguard --version
# Expected: 0.2.0

# 2. Check Node.js
node --version
# Expected: v18.x.x or higher

# 3. Check Git
git --version
# Expected: git version 2.x.x

# 4. Check Ollama (if using heal)
ollama --version
# Expected: ollama version x.x.x
```

---

## Uninstall

```bash
# Remove global package
npm uninstall -g fixguard

# Remove Ollama (if installed)
# macOS
brew uninstall ollama

# Linux
rm -rf ~/.ollama
sudo rm /usr/local/bin/ollama
```

---

## Troubleshooting

### "command not found: fixguard"

```bash
# Check npm global bin path
npm bin -g

# Add to PATH if needed
export PATH="$(npm bin -g):$PATH"
```

### "EACCES permission denied"

```bash
# Fix npm permissions
sudo chown -R $(whoami) ~/.npm
```

### "Ollama connection refused"

```bash
# Start Ollama server
ollama serve

# Check if running
curl http://localhost:11434/api/tags
```

---

## Next Steps

After installation, see [USER_GUIDE.md](./USER_GUIDE.md) for usage instructions.
