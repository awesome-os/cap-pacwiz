# Awesome-OS Pacwiz Sandboxed Execution Capability (`io.github.awesome-os.cap-pacwiz`)

Capability-gated multi-language sandboxed code execution for **`edition-forensic-lab`**, forked and distilled from [`rootcoder007/pacwiz`](https://github.com/rootcoder007/pacwiz).

Upstream `pacwiz` is licensed under **GPL-3.0-or-later**; the original `LICENSE`, `LICENSES/`, `REUSE.toml`, and `core/` reference implementation (`sandbox.rs`, `llock.rs`, `winbox.rs`, `poly.rs`, `egress.rs`, `lab.rs`) are preserved verbatim.

## Scope

This capability exposes **only sandboxed multi-language code execution** via Awesome-OS capabilities (no monolithic package-manager or agent sprawl):

- **`pacwiz.languages`** — Lists capability-gated runtime profiles (`node-ts`, `python`, `r`, `sh`, `c`, `cpp`, `sql`, `rust`, `go`, `ruby`, `java`) with read-only evidence mount and default-deny network policies.
- **`pacwiz.plan`** — Produces a deterministic `SandboxPlan` (`planId`, `backend`, `command`, `args`, `codeSha256`, `policySha256`, stripped secret env keys, read-only evidence mounts, clamped resource limits, and optional `io.github.awesome-os.cap-noqtis` ML-DSA-65 `receiptSpec`).
- **`pacwiz.exec`** — Runs code in an ephemeral scratch directory with stripped environment variables (API keys, tokens, credentials, and desktop session handles removed), strict timeout, bounded output buffer, and SHA-256 receipt digest. Supports `dryRun: true` for safe plan-only inspection.

## Files

- `cap/index.mts` — Zero-dependency, erasable-syntax TypeScript sandbox planner & executor.
- `cap/capability.mts` — Awesome-OS Native Capability entrypoint (`io.github.awesome-os.cap-pacwiz`).
- `manifest.json` — Capability manifest (`isolation: "section"`, `requires: ["io.github.awesome-os.cap-noqtis"]`).
- `scripts/build-prebuilt.mts` — SemVer-Triplet & OCI-CAS packing delegated to `awesome-os/buildchain`.
- `tests/pacwiz.test.mts` — Node.js built-in test suite.
- `core/` — Upstream Rust reference implementation retained under GPL-3.0-or-later.

## Usage

```sh
npm run build:prebuilt
npm test
```

## License

`GPL-3.0-or-later` — see [LICENSE](LICENSE).
