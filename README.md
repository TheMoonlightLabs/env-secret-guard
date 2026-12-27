# env-secret-guard

> Zero-dependency pre-commit, CI & MCP/Pi-harness secret leak scanner and supply-chain guard.

## Why env-secret-guard?
Accidental `.env` file commits, hardcoded high-entropy tokens, and runtime tool execution leaks represent one of the largest security vulnerabilities in modern agentic and developer workflows.

`env-secret-guard` provides:
1. **Pre-Commit Git Hook & CLI Runner**: Scans staged or repository files for forbidden credential filenames (`.env`, `id_rsa`, `.key`) and signatures.
2. **High-Precision Signatures + Shannon Entropy (>4.5)**: Detects AWS (`AKIA`), GitHub (`ghp_`), AI keys (`sk-`), Slack tokens (`xoxb-`), and unlabelled high-entropy crypto keys with minimal false positives.
3. **Sub-0.05ms Agent Tool Execution Interceptor (`beforeToolCallHook`)**: Drops directly into MCP servers or Pi agent harnesses to block credential exfiltration in `bash`, `curl`, or `write` commands before they hit the network.
4. **Zero Runtime Dependencies**: Pure ES module running natively on Node.js 18+.

## Quickstart

```bash
# Scan working directory
npx @moonlight/env-secret-guard .

# Or run programmatic content scan
import { scanContent, beforeToolCallHook } from '@moonlight/env-secret-guard';

const findings = scanContent(fileContent);
```

## Interactive Web Playground
Test your files or strings directly at: https://themoonlightlabs.github.io/env-secret-guard/
