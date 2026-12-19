// SPDX-License-Identifier: GPL-3.0-or-later
/**
 * @file cap/capability.mts
 * @description Native Capability entrypoint (`io.github.awesome-os.cap-pacwiz`).
 */
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  createSandboxPlan,
  DEFAULT_MAX_OUTPUT_BYTES,
  DEFAULT_MEMORY_LIMIT_MB,
  DEFAULT_TIMEOUT_MS,
  detectSandboxBackend,
  executeSandboxed,
  getSandboxLanguage,
  isSecretEnvName,
  MAX_MEMORY_LIMIT_MB,
  MAX_OUTPUT_BYTES,
  MAX_TIMEOUT_MS,
  SANDBOX_LANGUAGES,
  SECRET_ENV_NAMES,
  type SandboxBackend,
  type SandboxExecutionResult,
  type SandboxLanguageId,
  type SandboxLanguageSpec,
  type SandboxPlan,
  type SandboxPolicy,
  type SandboxReceiptSpec,
} from './index.mts';

export {
  createSandboxPlan,
  DEFAULT_MAX_OUTPUT_BYTES,
  DEFAULT_MEMORY_LIMIT_MB,
  DEFAULT_TIMEOUT_MS,
  detectSandboxBackend,
  executeSandboxed,
  getSandboxLanguage,
  isSecretEnvName,
  MAX_MEMORY_LIMIT_MB,
  MAX_OUTPUT_BYTES,
  MAX_TIMEOUT_MS,
  SANDBOX_LANGUAGES,
  SECRET_ENV_NAMES,
  type SandboxBackend,
  type SandboxExecutionResult,
  type SandboxLanguageId,
  type SandboxLanguageSpec,
  type SandboxPlan,
  type SandboxPolicy,
  type SandboxReceiptSpec,
};

const root = join(dirname(fileURLToPath(import.meta.url)), '..');

export const capabilityManifest = JSON.parse(
  readFileSync(join(root, 'manifest.json'), 'utf8'),
) as Record<string, unknown>;

export function createPacwizCapability() {
  return {
    'pacwiz.languages': (id?: SandboxLanguageId) =>
      id ? [getSandboxLanguage(id)] : [...SANDBOX_LANGUAGES],
    'pacwiz.plan': (lang: SandboxLanguageId, code: string, policy?: SandboxPolicy) =>
      createSandboxPlan(lang, code, policy),
    'pacwiz.exec': (lang: SandboxLanguageId, code: string, policy?: SandboxPolicy) =>
      executeSandboxed(lang, code, policy),
  };
}
