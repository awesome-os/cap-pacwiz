// SPDX-License-Identifier: GPL-3.0-or-later
import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  capabilityManifest,
  createPacwizCapability,
  createSandboxPlan,
  detectSandboxBackend,
  executeSandboxed,
  getSandboxLanguage,
  isSecretEnvName,
  MAX_MEMORY_LIMIT_MB,
  MAX_OUTPUT_BYTES,
  MAX_TIMEOUT_MS,
  SANDBOX_LANGUAGES,
  SECRET_ENV_NAMES,
} from '../cap/capability.mts';

test('capabilityManifest has required Awesome-OS fields and GPL-3.0-or-later license', () => {
  assert.equal(capabilityManifest.id, 'io.github.awesome-os.cap-pacwiz');
  assert.equal(capabilityManifest.license, 'GPL-3.0-or-later');
  assert.equal(capabilityManifest.isolation, 'section');
  assert.deepEqual(capabilityManifest.kinds, ['sandbox', 'runtime', 'security']);
  assert.deepEqual(capabilityManifest.requires, ['io.github.awesome-os.cap-noqtis']);
  assert.deepEqual(capabilityManifest.provides, [
    'pacwiz.languages',
    'pacwiz.plan',
    'pacwiz.exec',
  ]);
  assert.equal(capabilityManifest.prebuilt, 'prebuilt/manifest');
});

test('SANDBOX_LANGUAGES includes core forensic and polyglot runtimes with safe defaults', () => {
  const ids = SANDBOX_LANGUAGES.map((l) => l.id);
  for (const required of ['node-ts', 'python', 'r', 'sh', 'c', 'cpp', 'sql', 'rust', 'go', 'ruby', 'java']) {
    assert.ok(ids.includes(required as never), `Missing language: ${required}`);
  }
  for (const spec of SANDBOX_LANGUAGES) {
    assert.equal(spec.readOnlyEvidenceMount, true);
    assert.equal(spec.allowNetworkByDefault, false);
    assert.ok(spec.defaultTimeoutMs > 0 && spec.defaultTimeoutMs <= MAX_TIMEOUT_MS);
    assert.ok(spec.defaultMemoryLimitMb > 0 && spec.defaultMemoryLimitMb <= MAX_MEMORY_LIMIT_MB);
  }
  assert.equal(getSandboxLanguage('python').runtimeBinary, 'python3');
  assert.throws(() => getSandboxLanguage('cobol' as never), /Unsupported sandbox language/);
});

test('isSecretEnvName identifies upstream secret and desktop session env vars', () => {
  for (const name of SECRET_ENV_NAMES) {
    assert.equal(isSecretEnvName(name), true, `Expected secret: ${name}`);
  }
  assert.equal(isSecretEnvName('CUSTOM_API_TOKEN'), true);
  assert.equal(isSecretEnvName('DBUS_SESSION_BUS_ADDRESS'), true);
  assert.equal(isSecretEnvName('SSH_AUTH_SOCK'), true);
  assert.equal(isSecretEnvName('DISPLAY'), true);
  assert.equal(isSecretEnvName('FORENSIC_CASE_ID'), false);
  assert.equal(isSecretEnvName('TZ'), false);
});

test('detectSandboxBackend maps platforms correctly', () => {
  assert.equal(detectSandboxBackend('linux'), 'landlock-seccomp');
  assert.equal(detectSandboxBackend('darwin'), 'seatbelt');
  assert.equal(detectSandboxBackend('win32'), 'appcontainer');
  assert.equal(detectSandboxBackend('freebsd'), 'section');
});

test('createSandboxPlan enforces defaults, clamps limits, strips secrets, and emits receiptSpec', () => {
  const plan = createSandboxPlan('python', 'print("evidence-ok")', {
    readOnlyEvidencePaths: ['./evidence/case-01.dd'],
    timeoutMs: 999_999_999,
    memoryLimitMb: 999_999,
    maxOutputBytes: 999_999_999,
    env: {
      OPENAI_API_KEY: 'sk-should-be-stripped',
      GITHUB_TOKEN: 'ghp-should-be-stripped',
      FORENSIC_CASE_ID: 'CASE-42',
    },
    sealReceipt: true,
    dryRun: true,
  });

  assert.equal(plan.language, 'python');
  assert.equal(plan.backend, 'dry-run');
  assert.equal(plan.allowNetwork, false);
  assert.equal(plan.timeoutMs, MAX_TIMEOUT_MS);
  assert.equal(plan.memoryLimitMb, MAX_MEMORY_LIMIT_MB);
  assert.equal(plan.maxOutputBytes, MAX_OUTPUT_BYTES);
  assert.equal(plan.readOnlyEvidencePaths.length, 1);
  assert.deepEqual(plan.sanitizedEnvKeys, ['FORENSIC_CASE_ID']);
  assert.deepEqual(plan.strippedEnvKeys, ['GITHUB_TOKEN', 'OPENAI_API_KEY']);
  assert.match(plan.planId, /^pwz-[0-9a-f]{16}$/);
  assert.equal(plan.codeSha256.length, 64);
  assert.equal(plan.policySha256.length, 64);
  assert.deepEqual(plan.receiptSpec, {
    requiredCapability: 'io.github.awesome-os.cap-noqtis',
    algorithm: 'ML-DSA-65',
    codeSha256: plan.codeSha256,
    policySha256: plan.policySha256,
  });

  assert.throws(() => createSandboxPlan('node-ts', '   '), /non-empty/);
});

test('executeSandboxed supports dry-run mode without spawning a process', () => {
  const res = executeSandboxed('sql', 'SELECT count(*) FROM urls;', {
    dryRun: true,
    sealReceipt: true,
  });
  assert.equal(res.ok, true);
  assert.equal(res.status, 'planned');
  assert.equal(res.exitCode, null);
  assert.equal(res.stdout, '');
  assert.equal(res.sealedWith, 'cap-noqtis-pending');
  assert.equal(res.receiptDigest.length, 64);
});

test('executeSandboxed runs node-ts locally with stripped env and captures output', () => {
  const res = executeSandboxed(
    'node-ts',
    `console.log(JSON.stringify({
      ok: true,
      caseId: process.env.FORENSIC_CASE_ID ?? null,
      leakedKey: process.env.OPENAI_API_KEY ?? null,
      net: process.env.PACWIZ_NETWORK_ALLOWED
    }));`,
    {
      env: {
        FORENSIC_CASE_ID: 'LAB-99',
        OPENAI_API_KEY: 'sk-never-pass',
      },
      timeoutMs: 10_000,
    },
  );
  assert.equal(res.ok, true, res.stderr || res.error);
  assert.equal(res.status, 'completed');
  assert.equal(res.exitCode, 0);
  const parsed = JSON.parse(res.stdout.trim()) as Record<string, unknown>;
  assert.equal(parsed.ok, true);
  assert.equal(parsed.caseId, 'LAB-99');
  assert.equal(parsed.leakedKey, null);
  assert.equal(parsed.net, '0');
  assert.equal(res.outputSha256.length, 64);
  assert.equal(res.receiptDigest.length, 64);
});

test('executeSandboxed enforces timeout limit on runaway code', () => {
  const res = executeSandboxed('node-ts', 'setTimeout(() => {}, 10_000);', {
    timeoutMs: 300,
  });
  assert.equal(res.ok, false);
  assert.equal(res.status, 'timeout');
  assert.match(res.error ?? '', /timeout/i);
});

test('createPacwizCapability exposes languages, plan, and exec handlers', () => {
  const cap = createPacwizCapability();
  assert.equal(cap['pacwiz.languages']().length, SANDBOX_LANGUAGES.length);
  assert.equal(cap['pacwiz.languages']('r')[0].id, 'r');

  const plan = cap['pacwiz.plan']('sh', 'echo ok', { dryRun: true });
  assert.equal(plan.language, 'sh');
  assert.equal(plan.allowNetwork, false);

  const execRes = cap['pacwiz.exec']('node-ts', 'console.log("cap-ok")');
  assert.equal(execRes.ok, true);
  assert.equal(execRes.stdout.trim(), 'cap-ok');
});
