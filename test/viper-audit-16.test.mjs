import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import {
  scanContent,
  beforeToolCallHook
} from '../lib/index.mjs';

describe('Viper Audit #16 Regression Tests', () => {
  test('beforeToolCallHook blocks RSA private key in bash tool call', () => {
    const rsaMarker = '-----BEGIN ' + 'RSA PRIVATE KEY-----';
    const rsaCommand = 'cat <<EOF > key\n' + rsaMarker + '\nMIIEowIBAAKCAQEA0Y1...\n-----END RSA PRIVATE KEY-----\nEOF';
    const hookRes = beforeToolCallHook('bash', { command: rsaCommand });
    assert.equal(hookRes.allowed, false);
    assert.ok(hookRes.error.includes('BLOCKED'));
  });

  test('beforeToolCallHook blocks touching id_rsa or .key in write tool call', () => {
    const fileHookRes = beforeToolCallHook('write', { path: '/home/user/.ssh/' + 'id_rsa', content: 'data' });
    assert.equal(fileHookRes.allowed, false);
    assert.ok(fileHookRes.fileFinding.flagged);
  });

  test('scanContent detects unquoted high-entropy secrets in .env format', () => {
    const unquotedEnv = 'CUSTOM_CRED=' + '9aK2mP7xQ4vL8nR3tY6wZ1cB5fH0jD2e';
    const findings = scanContent(unquotedEnv);
    assert.ok(findings.length > 0);
  });

  test('scanContent detects github_pat_ format and long sk-proj- keys', () => {
    const fineGrainedPat = 'github_' + 'pat_11AAAAAAA0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890';
    const longSkProj = 'sk-' + 'proj-1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef';

    const findingsPat = scanContent(fineGrainedPat);
    assert.ok(findingsPat.some(f => f.type === 'github_token'));

    const findingsSk = scanContent(longSkProj);
    assert.ok(findingsSk.some(f => f.type === 'ai_api_key'));
  });
});
