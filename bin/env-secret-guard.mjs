#!/usr/bin/env node
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { scanContent, checkFileName } from '../lib/index.mjs';

function scanPath(pathStr) {
  let stats;
  try {
    stats = statSync(pathStr);
  } catch (err) {
    console.error(`Error reading ${pathStr}:`, err.message);
    return [];
  }

  const results = [];
  if (stats.isDirectory()) {
    const entries = readdirSync(pathStr);
    for (const entry of entries) {
      if (entry === '.git' || entry === 'node_modules') continue;
      results.push(...scanPath(join(pathStr, entry)));
    }
  } else {
    const fileCheck = checkFileName(pathStr);
    if (fileCheck.flagged) {
      results.push({
        file: pathStr,
        rule: fileCheck.reason,
        type: 'forbidden_file',
        entropy: 0,
        preview: pathStr
      });
    }

    try {
      const content = readFileSync(pathStr, 'utf8');
      results.push(...scanContent(content, pathStr));
    } catch {
      // Ignore binary files
    }
  }

  return results;
}

const args = process.argv.slice(2);
const targetPath = args[0] || '.';

const findings = scanPath(targetPath);

if (findings.length > 0) {
  console.error(`\x1b[31m[ENV-SECRET-GUARD] FAILED: ${findings.length} secret hazard(s) detected!\x1b[0m\n`);
  for (const f of findings) {
    console.error(`  - [${f.type}] ${f.rule} in ${f.file} (entropy: ${f.entropy}) -> ${f.preview}`);
  }
  process.exit(1);
} else {
  console.log(`\x1b[32m[ENV-SECRET-GUARD] PASSED: No secret leaks or forbidden env files found in ${targetPath}.\x1b[0m`);
  process.exit(0);
}
