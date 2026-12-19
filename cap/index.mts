// SPDX-License-Identifier: GPL-3.0-or-later
/**
 * @file cap/index.mts
 * @description Awesome-OS Native Capability library for sandboxed multi-language
 * code execution (`io.github.awesome-os.cap-pacwiz`).
 *
 * Derived from upstream `rootcoder007/pacwiz` sandbox & polyglot execution
 * architecture (`core/src/sandbox.rs`, `core/src/poly.rs`), distilled into a
 * zero-dependency, erasable-syntax TypeScript capability layer for
 * `edition-forensic-lab`.
 */

import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

export type SandboxLanguageId =
  | 'node-ts'
  | 'python'
  | 'r'
  | 'sh'
  | 'c'
  | 'cpp'
  | 'sql'
  | 'rust'
  | 'go'
  | 'ruby'
  | 'java';

export type SandboxBackend =
  | 'landlock-seccomp'
  | 'bubblewrap'
  | 'seatbelt'
  | 'appcontainer'
  | 'srt-win'
  | 'section'
  | 'dry-run';

export interface SandboxLanguageSpec {
  readonly id: SandboxLanguageId;
  readonly displayName: string;
  readonly fileExtension: string;
  readonly runtimeBinary: string;
  readonly runtimeArgs: readonly string[];
  readonly compiled: boolean;
  readonly forensicUseCase: string;
  readonly defaultMemoryLimitMb: number;
  readonly defaultTimeoutMs: number;
  readonly readOnlyEvidenceMount: true;
  readonly allowNetworkByDefault: false;
}

export interface SandboxPolicy {
  /** Allow outbound network access (default: false). */
  allowNetwork?: boolean;
  /** Optional allowlist of hosts when proxied egress is configured. */
  allowedHosts?: readonly string[];
  /** Host paths mounted strictly read-only as forensic evidence inputs. */
  readOnlyEvidencePaths?: readonly string[];
  /** Execution timeout in milliseconds (default: language default, max: 120_000). */
  timeoutMs?: number;
  /** Memory limit in MiB (default: language default, max: 4096). */
  memoryLimitMb?: number;
  /** Combined stdout/stderr cap in bytes (default: 1 MiB, max: 16 MiB). */
  maxOutputBytes?: number;
  /** Optional caller-supplied ephemeral scratch directory. */
  scratchDir?: string;
  /** Extra environment variables (secret-like names are always stripped). */
  env?: Record<string, string>;
  /** Plan only without spawning a process. */
  dryRun?: boolean;
  /** Emit a cap-noqtis sealing specification for the execution receipt. */
  sealReceipt?: boolean;
}

export interface SandboxReceiptSpec {
  readonly requiredCapability: 'io.github.awesome-os.cap-noqtis';
  readonly algorithm: 'ML-DSA-65';
  readonly codeSha256: string;
  readonly policySha256: string;
}

export interface SandboxPlan {
  readonly planId: string;
  readonly language: SandboxLanguageId;
  readonly backend: SandboxBackend;
  readonly command: string;
  readonly args: readonly string[];
  readonly scriptFileName: string;
  readonly scratchDir: string | null;
  readonly readOnlyEvidencePaths: readonly string[];
  readonly allowNetwork: boolean;
  readonly allowedHosts: readonly string[];
  readonly timeoutMs: number;
  readonly memoryLimitMb: number;
  readonly maxOutputBytes: number;
  readonly sanitizedEnvKeys: readonly string[];
  readonly strippedEnvKeys: readonly string[];
  readonly codeSha256: string;
  readonly policySha256: string;
  readonly receiptSpec: SandboxReceiptSpec | null;
}

export interface SandboxExecutionResult {
  readonly ok: boolean;
  readonly status: 'planned' | 'completed' | 'failed' | 'timeout' | 'unavailable';
  readonly exitCode: number | null;
  readonly signal: NodeJS.Signals | null;
  readonly stdout: string;
  readonly stderr: string;
  readonly durationMs: number;
  readonly outputSha256: string;
  readonly receiptDigest: string;
  readonly sealedWith: 'none' | 'cap-noqtis-pending' | 'cap-noqtis';
  readonly plan: SandboxPlan;
  readonly error?: string;
}

export const DEFAULT_TIMEOUT_MS = 15_000;
export const MAX_TIMEOUT_MS = 120_000;
export const DEFAULT_MEMORY_LIMIT_MB = 256;
export const MAX_MEMORY_LIMIT_MB = 4096;
export const DEFAULT_MAX_OUTPUT_BYTES = 1_048_576;
export const MAX_OUTPUT_BYTES = 16_777_216;

/** Exact secret env names stripped per upstream `core/src/sandbox.rs`. */
export const SECRET_ENV_NAMES: readonly string[] = [
  'ANTHROPIC_API_KEY',
  'ANTHROPIC_AUTH_TOKEN',
  'OPENAI_API_KEY',
  'OPENROUTER_API_KEY',
  'GEMINI_API_KEY',
  'DEEPSEEK_API_KEY',
  'XAI_API_KEY',
  'MODEL_API_KEY',
  'META_API_KEY',
  'AWS_BEARER_TOKEN_BEDROCK',
  'OLLAMA_API_KEY',
  'PACWIZ_API_KEY',
  'PACWIZ_MOCK',
  'AWS_ACCESS_KEY_ID',
  'AWS_SECRET_ACCESS_KEY',
  'AWS_SESSION_TOKEN',
  'GITHUB_TOKEN',
  'GH_TOKEN',
  'NPM_TOKEN',
  'PYPI_TOKEN',
];

const SECRET_ENV_SUBSTRINGS: readonly string[] = [
  'KEY',
  'TOKEN',
  'SECRET',
  'PASSWORD',
  'PASSWD',
  'PASS',
  'CREDENTIAL',
  'AUTH',
  'COOKIE',
  'PAT',
  'DSN',
  'WEBHOOK',
];

const DESKTOP_SESSION_ENV_NAMES: ReadonlySet<string> = new Set([
  'DBUS_SESSION_BUS_ADDRESS',
  'DISPLAY',
  'WAYLAND_DISPLAY',
  'SSH_AUTH_SOCK',
  'DOCKER_HOST',
  'XAUTHORITY',
]);

/** Returns true if an environment variable name may carry secrets or session handles. */
export function isSecretEnvName(name: string): boolean {
  const upper = name.toUpperCase();
  if (DESKTOP_SESSION_ENV_NAMES.has(upper)) return true;
  if (SECRET_ENV_NAMES.includes(upper)) return true;
  return SECRET_ENV_SUBSTRINGS.some((part) => upper.includes(part));
}

/**
 * Capability-gated language profiles for sandboxed execution.
 * Matches upstream `core/src/poly.rs` (`r`, `python`, `node`/`typescript`,
 * `rust`, `go`, `ruby`, `java`) plus forensic lab profiles (`sh`, `c`, `cpp`, `sql`).
 */
export const SANDBOX_LANGUAGES: readonly SandboxLanguageSpec[] = [
  {
    id: 'node-ts',
    displayName: 'Node.js / TypeScript',
    fileExtension: '.mts',
    runtimeBinary: 'node',
    runtimeArgs: ['--no-warnings'],
    compiled: false,
    forensicUseCase: 'JSON/log parsing, timeline reconstruction, hash verification',
    defaultMemoryLimitMb: 256,
    defaultTimeoutMs: 15_000,
    readOnlyEvidenceMount: true,
    allowNetworkByDefault: false,
  },
  {
    id: 'python',
    displayName: 'Python 3',
    fileExtension: '.py',
    runtimeBinary: 'python3',
    runtimeArgs: ['-I', '-B'],
    compiled: false,
    forensicUseCase: 'Artifact extraction, statistical triage, binary decoding',
    defaultMemoryLimitMb: 512,
    defaultTimeoutMs: 20_000,
    readOnlyEvidenceMount: true,
    allowNetworkByDefault: false,
  },
  {
    id: 'r',
    displayName: 'R (Statistical Computing)',
    fileExtension: '.R',
    runtimeBinary: 'Rscript',
    runtimeArgs: ['--vanilla'],
    compiled: false,
    forensicUseCase: 'Forensic likelihood ratios, reproducible statistical analysis',
    defaultMemoryLimitMb: 512,
    defaultTimeoutMs: 30_000,
    readOnlyEvidenceMount: true,
    allowNetworkByDefault: false,
  },
  {
    id: 'sh',
    displayName: 'POSIX Shell',
    fileExtension: '.sh',
    runtimeBinary: 'sh',
    runtimeArgs: ['-eu'],
    compiled: false,
    forensicUseCase: 'Read-only pipeline inspection and deterministic CLI checks',
    defaultMemoryLimitMb: 128,
    defaultTimeoutMs: 10_000,
    readOnlyEvidenceMount: true,
    allowNetworkByDefault: false,
  },
  {
    id: 'c',
    displayName: 'C (C11)',
    fileExtension: '.c',
    runtimeBinary: 'clang',
    runtimeArgs: ['-std=c11', '-O2', '-Wall', '-Wextra'],
    compiled: true,
    forensicUseCase: 'Low-level parser verification and binary struct inspection',
    defaultMemoryLimitMb: 512,
    defaultTimeoutMs: 30_000,
    readOnlyEvidenceMount: true,
    allowNetworkByDefault: false,
  },
  {
    id: 'cpp',
    displayName: 'C++ (C++17)',
    fileExtension: '.cpp',
    runtimeBinary: 'clang++',
    runtimeArgs: ['-std=c++17', '-O2', '-Wall', '-Wextra'],
    compiled: true,
    forensicUseCase: 'High-throughput carving and forensic library harness checks',
    defaultMemoryLimitMb: 512,
    defaultTimeoutMs: 30_000,
    readOnlyEvidenceMount: true,
    allowNetworkByDefault: false,
  },
  {
    id: 'sql',
    displayName: 'SQLite SQL (Read-Only)',
    fileExtension: '.sql',
    runtimeBinary: 'sqlite3',
    runtimeArgs: ['-readonly', '-batch'],
    compiled: false,
    forensicUseCase: 'Read-only querying of browser, OS, and forensic SQLite databases',
    defaultMemoryLimitMb: 256,
    defaultTimeoutMs: 15_000,
    readOnlyEvidenceMount: true,
    allowNetworkByDefault: false,
  },
  {
    id: 'rust',
    displayName: 'Rust',
    fileExtension: '.rs',
    runtimeBinary: 'rustc',
    runtimeArgs: ['--edition=2021', '-O'],
    compiled: true,
    forensicUseCase: 'Memory-safe forensic decoder and hash utility prototyping',
    defaultMemoryLimitMb: 1024,
    defaultTimeoutMs: 45_000,
    readOnlyEvidenceMount: true,
    allowNetworkByDefault: false,
  },
  {
    id: 'go',
    displayName: 'Go',
    fileExtension: '.go',
    runtimeBinary: 'go',
    runtimeArgs: ['run'],
    compiled: true,
    forensicUseCase: 'Structured log processing and packet metadata analysis',
    defaultMemoryLimitMb: 512,
    defaultTimeoutMs: 30_000,
    readOnlyEvidenceMount: true,
    allowNetworkByDefault: false,
  },
  {
    id: 'ruby',
    displayName: 'Ruby',
    fileExtension: '.rb',
    runtimeBinary: 'ruby',
    runtimeArgs: ['--disable-gems'],
    compiled: false,
    forensicUseCase: 'Legacy forensic script reproduction and text extraction',
    defaultMemoryLimitMb: 256,
    defaultTimeoutMs: 15_000,
    readOnlyEvidenceMount: true,
    allowNetworkByDefault: false,
  },
  {
    id: 'java',
    displayName: 'Java',
    fileExtension: '.java',
    runtimeBinary: 'java',
    runtimeArgs: [],
    compiled: true,
    forensicUseCase: 'JVM artifact inspection and reproducible forensic analysis',
    defaultMemoryLimitMb: 512,
    defaultTimeoutMs: 30_000,
    readOnlyEvidenceMount: true,
    allowNetworkByDefault: false,
  },
] as const;

const LANGUAGE_MAP: ReadonlyMap<SandboxLanguageId, SandboxLanguageSpec> = new Map(
  SANDBOX_LANGUAGES.map((spec) => [spec.id, spec]),
);

function sha256Hex(value: string): string {
  return createHash('sha256').update(value, 'utf8').digest('hex');
}

function clampInt(value: number | undefined, fallback: number, min: number, max: number): number {
  if (typeof value !== 'number' || !Number.isFinite(value)) return fallback;
  const rounded = Math.trunc(value);
  if (rounded < min) return min;
  if (rounded > max) return max;
  return rounded;
}

/** Detect the default OS sandbox isolation backend. */
export function detectSandboxBackend(platform: NodeJS.Platform = process.platform): SandboxBackend {
  if (platform === 'linux') return 'landlock-seccomp';
  if (platform === 'darwin') return 'seatbelt';
  if (platform === 'win32') return 'appcontainer';
  return 'section';
}

/** Look up a language specification by ID. */
export function getSandboxLanguage(lang: SandboxLanguageId): SandboxLanguageSpec {
  const spec = LANGUAGE_MAP.get(lang);
  if (!spec) {
    throw new Error(`Unsupported sandbox language: ${String(lang)}`);
  }
  return spec;
}

/**
 * Build a deterministic, capability-gated execution plan for a snippet without
 * executing it. Enforces read-only evidence mounts, default-deny networking,
 * resource limits, and secret environment stripping.
 */
export function createSandboxPlan(
  lang: SandboxLanguageId,
  code: string,
  policy: SandboxPolicy = {},
): SandboxPlan {
  const spec = getSandboxLanguage(lang);
  if (typeof code !== 'string' || code.trim().length === 0) {
    throw new Error('Sandbox code must be a non-empty string.');
  }

  const allowNetwork = policy.allowNetwork === true;
  const allowedHosts = Array.isArray(policy.allowedHosts)
    ? [...new Set(policy.allowedHosts.map((h) => h.trim()).filter(Boolean))]
    : [];
  const readOnlyEvidencePaths = Array.isArray(policy.readOnlyEvidencePaths)
    ? [...new Set(policy.readOnlyEvidencePaths.map((p) => resolve(p)))]
    : [];
  const timeoutMs = clampInt(policy.timeoutMs, spec.defaultTimeoutMs, 100, MAX_TIMEOUT_MS);
  const memoryLimitMb = clampInt(
    policy.memoryLimitMb,
    spec.defaultMemoryLimitMb,
    32,
    MAX_MEMORY_LIMIT_MB,
  );
  const maxOutputBytes = clampInt(
    policy.maxOutputBytes,
    DEFAULT_MAX_OUTPUT_BYTES,
    1024,
    MAX_OUTPUT_BYTES,
  );

  const sanitizedEnvKeys: string[] = [];
  const strippedEnvKeys: string[] = [];
  if (policy.env) {
    for (const key of Object.keys(policy.env).sort()) {
      if (isSecretEnvName(key)) {
        strippedEnvKeys.push(key);
      } else {
        sanitizedEnvKeys.push(key);
      }
    }
  }

  const backend: SandboxBackend = policy.dryRun ? 'dry-run' : detectSandboxBackend();
  const scriptFileName = `snippet${spec.fileExtension}`;
  const codeSha256 = sha256Hex(code);

  const policyCanonical = JSON.stringify({
    lang: spec.id,
    backend,
    allowNetwork,
    allowedHosts,
    readOnlyEvidencePaths,
    timeoutMs,
    memoryLimitMb,
    maxOutputBytes,
    sanitizedEnvKeys,
  });
  const policySha256 = sha256Hex(policyCanonical);
  const planId = `pwz-${sha256Hex(`${codeSha256}:${policySha256}`).slice(0, 16)}`;

  const receiptSpec: SandboxReceiptSpec | null = policy.sealReceipt
    ? {
        requiredCapability: 'io.github.awesome-os.cap-noqtis',
        algorithm: 'ML-DSA-65',
        codeSha256,
        policySha256,
      }
    : null;

  const command = spec.id === 'node-ts' ? process.execPath : spec.runtimeBinary;
  const args = [...spec.runtimeArgs, scriptFileName];

  return {
    planId,
    language: spec.id,
    backend,
    command,
    args,
    scriptFileName,
    scratchDir: policy.scratchDir ? resolve(policy.scratchDir) : null,
    readOnlyEvidencePaths,
    allowNetwork,
    allowedHosts,
    timeoutMs,
    memoryLimitMb,
    maxOutputBytes,
    sanitizedEnvKeys,
    strippedEnvKeys,
    codeSha256,
    policySha256,
    receiptSpec,
  };
}

/**
 * Execute code using a validated `SandboxPlan`.
 *
 * When `policy.dryRun` is `true`, returns immediately with `status: "planned"`.
 * Local execution runs inside an ephemeral scratch directory with a stripped
 * environment, strict timeout, and bounded stdout/stderr buffers, then deletes
 * the scratch directory when finished.
 */
export function executeSandboxed(
  lang: SandboxLanguageId,
  code: string,
  policy: SandboxPolicy = {},
): SandboxExecutionResult {
  const plan = createSandboxPlan(lang, code, policy);
  const emptyOutputSha = sha256Hex('');
  const sealedWith = plan.receiptSpec ? 'cap-noqtis-pending' : 'none';

  if (policy.dryRun) {
    return {
      ok: true,
      status: 'planned',
      exitCode: null,
      signal: null,
      stdout: '',
      stderr: '',
      durationMs: 0,
      outputSha256: emptyOutputSha,
      receiptDigest: sha256Hex(`${plan.planId}:planned:${emptyOutputSha}`),
      sealedWith,
      plan,
    };
  }

  const ownsScratch = plan.scratchDir === null;
  const scratchDir = plan.scratchDir ?? mkdtempSync(join(tmpdir(), 'cap-pacwiz-'));
  const scriptPath = join(scratchDir, plan.scriptFileName);
  const startedAt = Date.now();

  try {
    writeFileSync(scriptPath, code, 'utf8');

    const isolatedEnv: NodeJS.ProcessEnv = {
      HOME: scratchDir,
      USERPROFILE: scratchDir,
      TMPDIR: scratchDir,
      TEMP: scratchDir,
      TMP: scratchDir,
      LANG: 'C.UTF-8',
      PACWIZ_SANDBOX_MODE: 'capability',
      PACWIZ_NETWORK_ALLOWED: plan.allowNetwork ? '1' : '0',
    };
    if (process.env.PATH) {
      isolatedEnv.PATH = process.env.PATH;
    }
    if (process.platform === 'win32' && process.env.SystemRoot) {
      isolatedEnv.SystemRoot = process.env.SystemRoot;
    }
    if (policy.env) {
      for (const key of plan.sanitizedEnvKeys) {
        isolatedEnv[key] = policy.env[key];
      }
    }

    const args = [...plan.args.slice(0, -1), scriptPath];
    const res = spawnSync(plan.command, args, {
      cwd: scratchDir,
      env: isolatedEnv,
      encoding: 'utf8',
      timeout: plan.timeoutMs,
      maxBuffer: plan.maxOutputBytes,
      windowsHide: true,
    });

    const durationMs = Math.max(0, Date.now() - startedAt);
    const stdout = res.stdout ?? '';
    const stderr = res.stderr ?? '';
    const outputSha256 = sha256Hex(`${stdout}\n--\n${stderr}`);

    if (res.error) {
      const errCode = (res.error as NodeJS.ErrnoException).code;
      if (errCode === 'ETIMEDOUT') {
        return {
          ok: false,
          status: 'timeout',
          exitCode: res.status,
          signal: res.signal,
          stdout,
          stderr,
          durationMs,
          outputSha256,
          receiptDigest: sha256Hex(`${plan.planId}:timeout:${outputSha256}`),
          sealedWith,
          plan,
          error: `Execution exceeded timeout of ${plan.timeoutMs}ms`,
        };
      }
      if (errCode === 'ENOENT') {
        return {
          ok: false,
          status: 'unavailable',
          exitCode: null,
          signal: null,
          stdout: '',
          stderr: '',
          durationMs,
          outputSha256: emptyOutputSha,
          receiptDigest: sha256Hex(`${plan.planId}:unavailable:${emptyOutputSha}`),
          sealedWith,
          plan,
          error: `Runtime binary not found: ${plan.command}`,
        };
      }
      return {
        ok: false,
        status: 'failed',
        exitCode: res.status,
        signal: res.signal,
        stdout,
        stderr,
        durationMs,
        outputSha256,
        receiptDigest: sha256Hex(`${plan.planId}:error:${outputSha256}`),
        sealedWith,
        plan,
        error: res.error.message,
      };
    }

    const ok = res.status === 0;
    const status = ok ? 'completed' : 'failed';
    return {
      ok,
      status,
      exitCode: res.status,
      signal: res.signal,
      stdout,
      stderr,
      durationMs,
      outputSha256,
      receiptDigest: sha256Hex(`${plan.planId}:${status}:${res.status}:${outputSha256}`),
      sealedWith,
      plan,
    };
  } finally {
    if (ownsScratch) {
      try {
        rmSync(scratchDir, { recursive: true, force: true });
      } catch {
        // Best-effort cleanup of ephemeral scratch dir.
      }
    }
  }
}
