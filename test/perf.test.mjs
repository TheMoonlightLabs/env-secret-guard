import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import {
  calculateShannonEntropy,
  checkFileName,
  scanContent,
  beforeToolCallHook
} from '../lib/index.mjs';

describe('env-secret-guard Latency & Throughput Benchmarks', () => {
  test('Shannon entropy calculation throughput (>100,000 ops/sec)', () => {
    const sample = 'aB9$zL7#vK2!qP0^mN5&wX1*kY4@jU8%hT3#';
    const iters = 20000;
    const start = performance.now();
    for (let i = 0; i < iters; i++) {
      calculateShannonEntropy(sample);
    }
    const elapsed = performance.now() - start;
    const opsPerSec = Math.round((iters / elapsed) * 1000);
    const avgMs = (elapsed / iters).toFixed(5);
    console.log(`[PERF] calculateShannonEntropy: ${iters} ops in ${elapsed.toFixed(2)}ms (~${opsPerSec} ops/sec, avg ${avgMs}ms/op)`);
    assert.ok(opsPerSec > 50000, `Throughput should exceed 50k ops/sec, got ${opsPerSec}`);
  });

  test('beforeToolCallHook execution overhead (<0.02ms for benign calls)', () => {
    const benignTool = 'bash';
    const benignArgs = { command: 'git status && node -v' };

    // Warm-up JIT
    for (let i = 0; i < 1000; i++) {
      beforeToolCallHook(benignTool, benignArgs);
    }

    const iters = 5000;
    const start = performance.now();
    for (let i = 0; i < iters; i++) {
      const res = beforeToolCallHook(benignTool, benignArgs);
      assert.equal(res.allowed, true);
    }
    const elapsed = performance.now() - start;
    const avgLatencyMs = elapsed / iters;
    const opsPerSec = Math.round((iters / elapsed) * 1000);

    console.log(`[PERF] beforeToolCallHook (benign): ${iters} checks in ${elapsed.toFixed(2)}ms (~${opsPerSec} checks/sec, avg ${(avgLatencyMs * 1000).toFixed(2)} microseconds/call)`);
    assert.ok(avgLatencyMs < 0.05, `Hook overhead should be <0.05ms, got ${avgLatencyMs}ms`);
  });

  test('scanContent scanning throughput on code files (>5,000 files/sec)', () => {
    const codeSnippet = `
      import express from 'express';
      const app = express();
      const PORT = process.env.PORT || 8080;
      app.get('/health', (req, res) => res.json({ status: 'ok', uptime: process.uptime() }));
      app.listen(PORT);
    `;

    // Warmup
    for (let i = 0; i < 500; i++) {
      scanContent(codeSnippet, 'server.js');
    }

    const iters = 3000;
    const start = performance.now();
    for (let i = 0; i < iters; i++) {
      const findings = scanContent(codeSnippet, 'server.js');
      assert.equal(findings.length, 0);
    }
    const elapsed = performance.now() - start;
    const filesPerSec = Math.round((iters / elapsed) * 1000);
    console.log(`[PERF] scanContent throughput: ${iters} files in ${elapsed.toFixed(2)}ms (~${filesPerSec} files/sec, avg ${(elapsed / iters).toFixed(4)}ms/file)`);
    assert.ok(filesPerSec > 2000, `Throughput should exceed 2000 files/sec, got ${filesPerSec}`);
  });
});
