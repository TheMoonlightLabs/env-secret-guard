import test from "node:test";
import assert from "node:assert/strict";
import { scanContent, piSecretPreFlightHook, calculateShannonEntropy } from "../lib/index.mjs";

test("flags committed .env files", () => {
  const res = scanContent("PORT=3000\nDB=postgres", ".env");
  assert.equal(res.clean, false);
  assert.ok(res.findings.some(f => f.code === "SEC_FILE_001"));
  assert.equal(res.grade, "C");
});

test("flags AWS access key format", () => {
  const syntheticAwsKey = ["AKIA", "TEST", "EXAMPLE", "12345"].join("");
  const res = scanContent("export AWS_KEY=" + syntheticAwsKey, "config.sh");
  assert.equal(res.clean, false);
  assert.ok(res.findings.some(f => f.code === "SEC_001"));
});

test("flags OpenAI and Anthropic secret key prefixes", () => {
  const syntheticAiKey = ["sk-", "test_mock_token_for_ci_testing_1234567890"].join("");
  const res = scanContent("const key = '" + syntheticAiKey + "';", "app.js");
  assert.equal(res.clean, false);
  assert.ok(res.findings.some(f => f.code === "SEC_003"));
});

test("flags raw private key header format", () => {
  const syntheticPem = ["-----BEGIN ", "RSA ", "PRIVATE KEY-----\n", "MIIEowIBAAKCAQEA...\n", "-----END ", "RSA ", "PRIVATE KEY-----"].join("");
  const res = scanContent(syntheticPem, "id_rsa");
  assert.equal(res.clean, false);
  assert.ok(res.findings.some(f => f.code === "SEC_KEY_001"));
});

test("flags mutable Docker base image", () => {
  const res = scanContent("FROM node:latest\nWORKDIR /app", "Dockerfile");
  assert.equal(res.clean, false);
  assert.ok(res.findings.some(f => f.code === "SUP_001"));
});

test("piSecretPreFlightHook blocks critical secret writes", () => {
  const syntheticBlocked = ["AKIA", "TEST", "EXAMPLE", "12345"].join("");
  const blocked = piSecretPreFlightHook("write", {
    path: ".env",
    content: "SECRET=" + syntheticBlocked
  });
  assert.equal(blocked.allow, false);
  assert.equal(blocked.blocked, true);
  assert.ok(blocked.reason.includes("Blocked by env-secret-guard"));

  const allowed = piSecretPreFlightHook("write", {
    path: "README.md",
    content: "# Safe documentation"
  });
  assert.equal(allowed.allow, true);
  assert.equal(allowed.blocked, false);
});

test("calculates Shannon entropy correctly", () => {
  const lowEntropy = calculateShannonEntropy("aaaaaaaaaa");
  assert.equal(lowEntropy, 0);
  const highEntropy = calculateShannonEntropy("4f8a9b2c1d3e5f7a");
  assert.ok(highEntropy > 3.0);
});
