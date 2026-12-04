---
name: zero-telemetry-skill
description: Audit app source and release packages for analytics, crash uploads, device identifiers, remote assets, and outbound requests. Use for privacy reviews, offline-first releases, telemetry removal, and verification of data collection claims.
license: Apache-2.0
---

# Zero Telemetry

## Establish what ships

- Identify the release artifacts, targets, third-party SDKs, and release build flags. Record which network features the user has explicitly approved and what can trigger each one. For a fully offline app, the allowed outbound set is empty, including update checks, remotely hosted assets, and crash uploads.
- With Node.js 22 or newer, run `node "<skill-directory>/scripts/scan.mjs" "<project-root>" --json`. Resolve the script path relative to this `SKILL.md`. If Node is unavailable, inspect dependencies, manifests, runtime code, startup hooks, and resource URLs with the repository's tools. Scan the release package or publish folder with `--artifacts`. Record exclusions, limits, and unresolved dependencies.
- Read [Audit playbook](references/audit.md) for platform-specific entry points, offline alternatives, and release evidence. Follow findings to actual initialization and sends, including merged manifests, transitive libraries, generated code, native plugins, and background processes. A static match is a lead. Treat it as confirmed only after tracing how it can run or observing a network attempt.

## Remove and verify

- When the user requests changes, remove confirmed unwanted SDKs, initialization hooks, upload queues, endpoint config, and now-unused permissions together. Update lockfiles through the project toolchain. Replace remote assets with appropriately licensed local files and keep crash diagnostics local and user-controlled. Keep intentional features within the approved scope and preserve offline behavior on failure.
- Rebuild and test the same release configuration. Record the package hash with `--artifacts --sha256`. Exercise fresh install, launch, idle, typical flows, resume, and offline-to-online transitions while observing attempts from the app and its helpers. Use `--har`, `--events`, or `--sysmon` to summarize existing captures locally. Test crash handling only where you can safely induce and observe it in a disposable environment. Use synthetic data and keep captures local.
- Report file and line evidence, the tested artifact, changes, approved traffic, observed attempts, and coverage gaps. State conclusions against the tested build and scenarios. For example, “No outbound attempts observed during launch or idle on build X on platform Y.” Mark runtime verification pending when a capture or representative build is unavailable.
