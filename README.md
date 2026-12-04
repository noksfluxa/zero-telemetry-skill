<p align="center"><img src="assets/mascot.png" alt="A ghost with sunglasses cutting a telemetry cable" width="240"></p>

<h1 align="center">Zero Telemetry Skill</h1>

<p align="center"><strong>Know what your app sends before your users do.</strong></p>

<p align="center">
  <a href="#install">Quick start</a> · <a href="#run-a-privacy-audit-with-an-agent-skill">Agent setup</a> · <a href="#find-telemetry-and-audit-outbound-network-calls">Scanner options</a> · <a href="references/audit.md">Audit playbook</a>
</p>

<p align="center"><img src="https://img.shields.io/badge/Node.js-22%2B-339933?logo=node.js&amp;logoColor=white" alt="Node.js 22 or newer"> <img src="https://img.shields.io/badge/platform-Windows%20%7C%20macOS%20%7C%20Linux-277da1" alt="Windows, macOS and Linux"> <img src="https://img.shields.io/badge/license-Apache--2.0-blue" alt="Apache 2.0 license"></p>

Zero Telemetry helps you find analytics SDKs, crash uploads, device identifiers, remote assets, and outbound connections in your source and release packages. Use the Agent Skill with your coding agent to investigate findings and remove unwanted tracking, or run the scanner yourself in the terminal and CI.

Use it to remove telemetry from a codebase, strip analytics and tracking, or audit outbound network calls while building a local-first offline app. Findings give you a place to investigate whether a tracking SDK is actually used in the release.

Built for privacy audits and offline-first desktop, mobile, and web apps. Runs on Windows, macOS, and Linux with Node.js 22 or newer and no runtime npm dependencies.

Scan projects using JavaScript, TypeScript, Python, C#, C++, Java, Kotlin, Swift, Go, Rust, Dart, PHP, and more. Supported source, configuration, manifest, and package formats are inspected using the rules that apply to each format.

- **Scan what ships** including source, manifests, lockfiles, and supported release archives.
- **Follow the evidence** with file locations, rule IDs, and local analysis of network captures.
- **Work with your agent** in Codex, Claude Code, GitHub Copilot, Gemini CLI, and other Agent Skills clients.

## Install

Use Node.js 22 or newer on Windows, macOS, or Linux. Install the CLI and skill installer globally:

```sh
npm install --global zero-telemetry-skill
zero-telemetry --help
```

Install the skill for your agent across your local projects. Run the command for each agent you use:

```sh
zero-telemetry-install --agent codex --scope user
zero-telemetry-install --agent claude --scope user
zero-telemetry-install --agent copilot --scope user
zero-telemetry-install --agent cursor --scope user  # Cursor or Grok Build Agents Window
zero-telemetry-install --agent gemini --scope user
zero-telemetry-install --agent grok --scope user    # Grok Build Terminal UI
```

Local user skills may need separate setup for cloud or remote agent sessions. Start a new agent session after installation. To scan a project, run `zero-telemetry . --fail-on high` from its directory.

Alternatively, install from a checkout:

```sh
git clone https://github.com/noksfluxa/zero-telemetry-skill.git
cd zero-telemetry-skill
npm install --global .
```

You can run `node /path/to/zero-telemetry-skill/scripts/scan.mjs` and `node /path/to/zero-telemetry-skill/scripts/install.mjs` directly from a checkout. Quote paths with spaces. If Windows PowerShell blocks the script shims, use `npm.cmd`, `zero-telemetry.cmd`, and `zero-telemetry-install.cmd`.

## Run a privacy audit with an agent skill

The Zero Telemetry Skill gives Claude Code, Cursor, and the other supported agents below a privacy audit workflow.

Select the installer profile for your client. `--root` targets another checkout. `--scope user` installs for all projects in the selected client.

| Client | `--agent` | Project skill directory | User skill directory |
| --- | --- | --- | --- |
| Codex | `codex` | `.agents/skills` | `~/.agents/skills` |
| Claude Code | `claude` | `.claude/skills` | `~/.claude/skills` |
| GitHub Copilot | `copilot` | `.github/skills` | `~/.copilot/skills` |
| Cursor / Grok Build Agents Window | `cursor` | `.cursor/skills` | `~/.cursor/skills` |
| Gemini CLI | `gemini` | `.gemini/skills` | `~/.gemini/skills` |
| Grok Build Terminal UI | `grok` | `.grok/skills` | `~/.grok/skills` |

The installer refuses to replace an existing skill unless you pass `--update`. Updates back up the previous folder, including local edits, and print the backup path. For another Agent Skills client, copy `SKILL.md`, `LICENSE`, `NOTICE`, `scripts/`, and `references/` together into its skills directory under `zero-telemetry-skill/`. The agent needs access to the project and a local shell with Node.js to run the scanner. [Agent Skills format](https://agentskills.io/specification)

The release workflow builds a portable skill ZIP. In Claude, upload it from **Customize → Skills** where custom skills are enabled. The hosted session needs access to the files you want audited and Node.js 22 or newer to run the scanner. [Claude custom skill uploads](https://support.claude.com/en/articles/12512198-how-to-create-custom-skills)

Start a new session and ask the agent to use `zero-telemetry-skill`.

> Audit this checkout and its release package for analytics, crash uploads, and unintended outbound requests. Give me file and line evidence, explain how each finding could run, and list the scenarios that still need runtime testing.

## Find telemetry and audit outbound network calls

| Option | Behavior |
| --- | --- |
| `--json` | Machine-readable findings, counts, and scan coverage |
| `--sarif` | SARIF 2.1.0 findings for local review tooling or a CI code-scanning integration |
| `--artifacts` | Read ZIP-based packages and search compiled files for privacy-related strings |
| `--sha256` | Record a SHA-256 for a single scanned package, binary, or manifest |
| `--baseline REPORT.json` | Use an earlier `--json` report so the gate counts new occurrences. The report still shows existing findings. |
| `--fail-on high` | Exit `2` for unexcepted high-confidence leads |
| `--fail-on review` | Exit `2` for any unexcepted finding, including generic network APIs |
| `--fail-on-incomplete` | Exit `3` for skipped files in scope, scan limits, or no scanned text, unless exit `2` takes precedence |
| `--include-generated` | Walk generated subdirectories as well, or point the scanner directly at a build folder |
| `--max-file-bytes N` | Adjust the per-file text cap, 8 MiB by default and up to 32 MiB |
| `--policy FILE` | Load a named exceptions file instead of the default `.zero-telemetry.json` |

The scanner inspects source, configuration, manifests, and lockfiles locally. It skips dependency caches, installed skill directories, and generated folders by default. Scan the shipping package or build folder separately. Coverage records opaque binaries, symlinks, and unreadable or oversized files that the scanner encounters. Test source findings are marked `review`. Exit `0` means the requested gate passed. Exit `1` means the command failed.

### Find analytics and tracking in a release package

```sh
zero-telemetry App.msix --artifacts --sha256 --json
zero-telemetry ./publish --artifacts --max-file-bytes 33554432
zero-telemetry . --json > ../telemetry-baseline.json
zero-telemetry . --baseline ../telemetry-baseline.json --fail-on high --sarif
```

Artifact mode reads ZIP, ZIP64, APK, AAB, IPA, MSIX, JAR, and related ZIP-based packages without extracting files. It can read one nested archive layer, review packaged text, and search executables, shared libraries, bytecode, and similar files for readable strings. Binary matches are review leads and carry byte offsets. Coverage records unsupported entries and limits. Use a baseline captured with the same scope and flags, and review that baseline before using it as a gate.

Structured inspection covers npm dependency metadata, .NET runtime manifests, CycloneDX JSON inventories, Android binary XML, Apple binary and XML privacy files, and Appx manifests. Evidence distinguishes package identities and scopes, manifest declarations, compiled strings, and simple local JavaScript and TypeScript destination bindings. [Android manifest merging](https://developer.android.com/build/manage-manifests) · [Apple privacy manifests](https://developer.apple.com/documentation/bundleresources/privacy-manifest-files) · [npm lockfile format](https://docs.npmjs.com/cli/v11/configuring-npm/package-lock-json)

### Review browser runtime evidence

```sh
zero-telemetry --har release-run.har --allow-origin https://app.example.invalid --fail-on-external --json
```

The HAR reader groups recorded HTTP and WebSocket requests by origin, highlights telemetry-like destinations, and reports unsuccessful entries. It omits paths, query strings, headers, and bodies. Origin labels default to stable hashes. Use `--show-origins` for a local host inventory and `--allow-origin` for each approved scheme, host, and port. The gate reports external requests that appear in the capture. Correlate the capture with the wider runtime checks in the playbook. [Export a sanitized HAR in Chrome DevTools](https://developer.chrome.com/docs/devtools/network/reference#save-a-log-of-requests)

### Review native process evidence

```sh
zero-telemetry --events capture.json --process app-start --fail-on-external --fail-on-incomplete
zero-telemetry --sysmon export.xml --process YOUR-PROCESS-GUID --fail-on-external --json
```

Use the [capture schema](references/audit.md#process-network-evidence-format) for normalized records from your platform's observation tools. The Windows importer reads existing Sysmon XML process creation, outbound connection, and DNS events. It groups helpers by process identity and marks uncertain capture coverage. Hostnames are hashed by default. [Sysmon event reference](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)

### Reviewed exceptions

After tracing a finding, record the exact path, rule, and fingerprint from the report in `.zero-telemetry.json`. Add the reason the behavior is acceptable. The fingerprint follows the matching line if it moves and expires when the trimmed line changes.

```json
{
  "version": 1,
  "exceptions": [
    {
      "path": "app.html",
      "rule": "remote-asset",
      "fingerprint": "1320147754b969811d83759d",
      "reason": "This fixture is never included in the shipping application."
    }
  ]
}
```

The report counts exceptions and reports unused entries for review. Keep exceptions narrow and check CI policy changes alongside source changes.

## Verify offline-first privacy claims

A static match is a lead, and a clean scan covers only the files and patterns inspected. The [release audit playbook](references/audit.md) covers runtime traffic, process attribution, DNS, background retries, mobile permissions and manifests, and safe local replacements. Use it to support a scoped privacy claim for a particular release build and set of tested scenarios.

For app store privacy compliance, use the inventory and runtime evidence to review your release against the current requirements of each store. The review and declarations remain your responsibility.

## Development

Run `npm test` for scanner fixtures, exception handling, and the installer. `npm run test:package` installs the tarball offline and exercises the standalone CLI and all six skill layouts. CI runs both on Windows, macOS, and Linux with Node.js 22, 24, and 26. A version tag triggers those checks before GitHub publishes the tarball, skill ZIP, and checksums. To inspect a small fixture, run `npm run demo`.

For a missed or incorrect match, include the input type, rule ID if present, and a minimal snippet with any real destinations replaced.

Copyright © 2026 NoksFluxa™. Licensed under [Apache-2.0](LICENSE). See [NOTICE](NOTICE).

