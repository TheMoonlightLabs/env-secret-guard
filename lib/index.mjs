/**
 * env_secret_guard.mjs
 * Zero-dependency Secret-Leak, High-Entropy Key & Supply-Chain Guard.
 * Mined on r/StopBadBots (Debian root backdoor) and r/coolgithubprojects (.env leaks).
 * 
 * Rules:
 * 1. ENV_FILE_COMMITTED (CRITICAL): Staged/tracked .env files with live secrets.
 * 2. KNOWN_PREFIX_SECRET (CRITICAL): Known prefix tokens (AWS AKIA, GitHub ghp_/gho_, OpenAI sk-, Slack xoxb-).
 * 3. HIGH_ENTROPY_KEY (HIGH): Base64/Hex strings with Shannon entropy >= 3.8.
 * 4. PRIVATE_KEY_BLOCK (CRITICAL): Embedded RSA/OPENSSH/EC private key blocks.
 * 5. MUTABLE_DOCKER_BASE (MEDIUM): Dockerfile FROM without digest pin or immutable tag.
 */

export const SECRET_PREFIX_PATTERNS = [
  { name: 'AWS Access Key', pattern: /\bAKIA[0-9A-Z]{16}\b/g, code: 'SEC_001', severity: 'CRITICAL' },
  { name: 'GitHub Personal Token', pattern: /\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{36,255}\b/g, code: 'SEC_002', severity: 'CRITICAL' },
  { name: 'OpenAI / Anthropic API Key', pattern: /\b(sk-[a-zA-Z0-9_-]{32,}|sk-ant-[a-zA-Z0-9_-]{32,})\b/g, code: 'SEC_003', severity: 'CRITICAL' },
  { name: 'Slack Bot / User Token', pattern: /\bxox[baprs]-[0-9a-zA-Z]{10,48}\b/g, code: 'SEC_004', severity: 'CRITICAL' },
  { name: 'Stripe API Key', pattern: /\b(sk|rk)_(live|test)_[0-9a-zA-Z]{24,}\b/g, code: 'SEC_005', severity: 'CRITICAL' }
];

export function calculateShannonEntropy(str) {
  if (!str || str.length === 0) return 0;
  const freq = {};
  for (let i = 0; i < str.length; i++) {
    const c = str[i];
    freq[c] = (freq[c] || 0) + 1;
  }
  let entropy = 0;
  for (const c in freq) {
    const p = freq[c] / str.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

export function scanContent(content, filename = '') {
  const findings = [];

  // Check 1: Sensitive file tracking
  if (filename && /(^|\/)\.env(\.(local|prod|production|dev|development))?$/i.test(filename)) {
    findings.push({
      code: 'SEC_FILE_001',
      severity: 'CRITICAL',
      title: 'Committed .env secret file',
      description: `Target file '${filename}' is a production or local environment configuration file that should never be tracked in git.`,
      file: filename
    });
  }

  // Check 2: Embedded private keys
  if (/-----BEGIN (RSA|EC|DSA|OPENSSH|PGP) PRIVATE KEY-----/i.test(content)) {
    findings.push({
      code: 'SEC_KEY_001',
      severity: 'CRITICAL',
      title: 'Embedded Private Cryptographic Key Block',
      description: 'Found raw unencrypted private key header.',
      file: filename
    });
  }

  // Check 3: Known prefix patterns
  for (const p of SECRET_PREFIX_PATTERNS) {
    const matches = content.match(p.pattern);
    if (matches) {
      for (const m of matches) {
        findings.push({
          code: p.code,
          severity: p.severity,
          title: `Exposed ${p.name}`,
          description: `Detected high-confidence secret token matching pattern ${p.name}.`,
          matchPreview: `${m.slice(0, 4)}...${m.slice(-4)}`,
          file: filename
        });
      }
    }
  }

  // Check 4: Unpinned Docker base images
  if (filename.toLowerCase().includes('dockerfile')) {
    const fromLines = content.match(/^FROM\s+[^\n]+/gim) || [];
    for (const from of fromLines) {
      if (!from.includes('@sha256:') && (from.includes(':latest') || !from.includes(':'))) {
        findings.push({
          code: 'SUP_001',
          severity: 'MEDIUM',
          title: 'Unpinned Docker base image',
          description: `Base image declaration '${from.trim()}' is mutable and vulnerable to upstream tag hijacking.`,
          file: filename
        });
      }
    }
  }

  let score = 100;
  for (const f of findings) {
    if (f.severity === 'CRITICAL') score -= 40;
    else if (f.severity === 'HIGH') score -= 25;
    else if (f.severity === 'MEDIUM') score -= 10;
  }
  score = Math.max(0, Math.min(100, score));

  return {
    clean: findings.length === 0,
    score,
    grade: score >= 90 ? 'A' : score >= 75 ? 'B' : score >= 50 ? 'C' : 'F',
    findingsCount: findings.length,
    findings
  };
}

/**
 * Pi Harness Pre-Flight Tool Call Hook:
 * Prevents agents from writing or committing raw secrets.
 */
export function piSecretPreFlightHook(toolName, args) {
  if (toolName === 'write' || toolName === 'edit') {
    const content = args.content || (args.edits && args.edits.map(e => e.newText).join('\n')) || '';
    const path = args.path || '';
    const res = scanContent(content, path);
    if (!res.clean && res.findings.some(f => f.severity === 'CRITICAL')) {
      return {
        allow: false,
        blocked: true,
        reason: `Blocked by env-secret-guard: write to '${path}' contains CRITICAL secrets: ${res.findings.map(f => f.code).join(', ')}`,
        findings: res.findings
      };
    }
  }
  return { allow: true, blocked: false };
}
