/**
 * env-secret-guard: Core Secret Detection Engine
 * Zero external dependencies. Fast Shannon entropy calculation + high-precision regex signatures.
 */

export const SECRET_PATTERNS = [
  {
    name: 'AWS Access Key ID',
    pattern: /\b(AKIA[0-9A-Z]{16})\b/g,
    type: 'aws_key'
  },
  {
    name: 'GitHub Personal Access Token',
    pattern: /\b(gh[pousr]_[A-Za-z0-9_]{36,255})\b/g,
    type: 'github_token'
  },
  {
    name: 'OpenAI / Anthropic API Key',
    pattern: /\b(sk-(?:live|ant|proj)?[A-Za-z0-9_-]{32,100})\b/g,
    type: 'ai_api_key'
  },
  {
    name: 'Slack Token',
    pattern: /\b(xox[baprs]-[0-9]{10,13}-[0-9]{10,13}[a-zA-Z0-9-]*)\b/g,
    type: 'slack_token'
  },
  {
    name: 'Private Key Block',
    pattern: /-----BEGIN\s+(?:RSA|OPENSSH|DSA|EC|PGP)?\s*PRIVATE KEY-----/gi,
    type: 'private_key'
  },
  {
    name: 'Generic Bearer / Auth Secret Assignment',
    pattern: /(?:password|secret|apikey|api_key|token|access_token|private_key)\s*[:=]\s*["']?([A-Za-z0-9/+=_~#$!^&*@%-]{16,128})["']?/gi,
    type: 'generic_assignment'
  }
];

export const FORBIDDEN_FILENAMES = [
  /^\.env(\.[a-zA-Z0-9_-]+)?$/i,
  /^id_rsa(\.pub)?$/i,
  /^id_ed25519(\.pub)?$/i,
  /^.*\.pem$/i,
  /^.*\.p12$/i,
  /^.*\.key$/i
];

/**
 * Calculates Shannon entropy of a string (bits per symbol).
 */
export function calculateShannonEntropy(str) {
  if (!str || str.length === 0) return 0;
  const len = str.length;
  const frequencies = new Map();
  for (let i = 0; i < len; i++) {
    const char = str[i];
    frequencies.set(char, (frequencies.get(char) || 0) + 1);
  }
  let entropy = 0;
  for (const count of frequencies.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return Number(entropy.toFixed(3));
}

/**
 * Scans a file name for forbidden credential/env filenames.
 */
export function checkFileName(filename) {
  const baseName = filename.split('/').pop().split('\\').pop();
  for (const regex of FORBIDDEN_FILENAMES) {
    if (regex.test(baseName)) {
      return {
        flagged: true,
        reason: `Forbidden file commit detected: ${baseName}`
      };
    }
  }
  return { flagged: false };
}

/**
 * Scans text content for known secret patterns and high-entropy assignments.
 */
export function scanContent(content, filename = 'buffer') {
  const findings = [];
  if (!content || typeof content !== 'string') return findings;

  // 1. Signature-based scanning
  for (const sig of SECRET_PATTERNS) {
    sig.pattern.lastIndex = 0;
    let match;
    while ((match = sig.pattern.exec(content)) !== null) {
      const matchedStr = match[1] || match[0];
      const entropy = calculateShannonEntropy(matchedStr);
      findings.push({
        code: sig.type,
        rule: sig.name,
        type: sig.type,
        file: filename,
        entropy,
        preview: matchedStr.substring(0, 4) + '...' + matchedStr.substring(matchedStr.length - 4),
        index: match.index
      });
    }
  }

  // Check forbidden filename if provided
  if (filename && filename !== 'buffer') {
    const fileCheck = checkFileName(filename);
    if (fileCheck.flagged) {
      findings.push({
        code: 'SEC_FILE_001',
        rule: fileCheck.reason,
        type: 'forbidden_file',
        file: filename,
        entropy: 0,
        preview: filename,
        index: 0
      });
    }
  }

  // 2. High-entropy token extraction (unprefixed long strings in quoted assignments)
  const assignmentRegex = /["']([A-Za-z0-9/+=_~#$!^&*@%-]{20,100})["']/g;
  let match;
  while ((match = assignmentRegex.exec(content)) !== null) {
    const candidate = match[1];
    // skip common hashes/guid/uuids
    if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(candidate)) continue;
    if (/^[0-9a-f]{32,64}$/i.test(candidate)) continue; // md5/sha256 commit hashes

    const entropy = calculateShannonEntropy(candidate);
    if (entropy >= 4.5) {
      // Check if already captured by signatures
      const alreadyCaptured = findings.some(f => Math.abs(f.index - match.index) < 10);
      if (!alreadyCaptured) {
        findings.push({
          code: 'HIGH_ENTROPY',
          rule: 'High Entropy Credential (Entropy >= 4.5)',
          type: 'high_entropy_secret',
          file: filename,
          entropy,
          preview: candidate.substring(0, 4) + '...' + candidate.substring(candidate.length - 4),
          index: match.index
        });
      }
    }
  }

  // Compute summary metadata
  const clean = findings.length === 0;
  let score = 100;
  for (const f of findings) {
    if (f.type === 'private_key' || f.type === 'aws_key' || f.code === 'SEC_FILE_001') score -= 35;
    else score -= 20;
  }
  score = Math.max(0, Math.min(100, score));
  const grade = score >= 90 ? 'A' : score >= 75 ? 'B' : score >= 50 ? 'C' : 'F';

  findings.clean = clean;
  findings.score = score;
  findings.grade = grade;

  return findings;
}

/**
 * Pre-flight hook for AI agent tool execution interceptors (e.g. bash, curl, write).
 * Runs in <0.02ms.
 */
export function beforeToolCallHook(toolName, args) {
  const startTime = performance.now();
  const serialized = typeof args === 'string' ? args : JSON.stringify(args || {});

  // Fast check: look for key markers first
  if (
    serialized.includes('AKIA') ||
    serialized.includes('ghp_') ||
    serialized.includes('sk-') ||
    serialized.includes('xoxb-') ||
    serialized.includes('BEGIN PRIVATE KEY') ||
    serialized.includes('.env')
  ) {
    const findings = scanContent(serialized, `tool:${toolName}`);
    const fileFinding = args?.path ? checkFileName(args.path) : { flagged: false };

    if (findings.length > 0 || fileFinding.flagged) {
      return {
        allow: false,
        allowed: false,
        blocked: true,
        duration_ms: Number((performance.now() - startTime).toFixed(3)),
        reason: `Blocked by env-secret-guard: tool_call '${toolName}' contains secret credentials or touches restricted env files!`,
        error: `BLOCKED: tool_call '${toolName}' contains secret credentials or touches restricted env files!`,
        findings,
        fileFinding
      };
    }
  }

  return {
    allow: true,
    allowed: true,
    blocked: false,
    duration_ms: Number((performance.now() - startTime).toFixed(3))
  };
}

// Aliases for compatibility
export const piSecretPreFlightHook = beforeToolCallHook;
export const mcpPreFlightHook = beforeToolCallHook;
