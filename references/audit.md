# Privacy release audit

## Trace the release

1. Record the commit, artifact SHA-256, target OS and architecture, and build flavor. Audit the dependencies resolved for that flavor and the actual distributed resources. Debug flags and app store packaging can change initialization and permissions.
2. Follow each signal from local source to release activation. Record the trigger, endpoint or sink, payload fields, persistence and retry behavior, and user control. Review SDK defaults and merged configuration where a direct call site is absent. Hashing a persistent device identifier preserves its ability to link events.
3. Match remote assets to local copies and applicable licenses. Check CSS imports, fonts, script tags, embeds, service-worker precaches, update feeds, and webviews. Check local crash and log retention as a separate data-handling question.

| Surface | What to inspect | Offline option |
| --- | --- | --- |
| Browser or Electron | HTML and production chunks, CSS imports, service workers, preload and main processes, updater and crash reporter | Bundle assets with attribution, remove automatic updates, and display local diagnostic details on request |
| Android and hybrid apps | Gradle runtime graph, merged manifest, content providers and startup initializers, native libraries, WorkManager jobs, bundled web assets | Remove telemetry SDK and auto-init entries, audit jobs, and remove network permissions when the app has no approved need |
| iOS and macOS | Linked frameworks, privacy manifests, entitlements, Info.plist, background tasks, native extensions, webviews | Ship resources locally, remove reporting and remote dependencies, and review surviving entitlements against actual features |
| Windows and Linux | Packaged DLLs/shared objects, startup and update services, crash handlers, app manifests, bundled frontend, native children | Keep bounded local logs, offer explicit local export, and use local data storage |

An endpoint can be supplied at runtime by configuration, DNS, native code, browser policy, or a vendor framework. Static scanning cannot establish that these paths are absent. Inspect compiled artifacts with suitable local tooling and add capture evidence for each target.

Some desktop packages run media, rendering, or conversion helpers. Trace the selected helper executable, accepted input types, argument construction, and helper protocol configuration. If all inputs are intended to be local, verify enforcement applies to nested resource references and every related probing, tagging, or conversion call. Test representative files after narrowing protocol access. [FFmpeg input protocol options](https://ffmpeg.org/ffmpeg-protocols.html)

## Observe the release locally

- Use a clean profile, simulator, or disposable device and synthetic data. Start observation before launch and establish a baseline for background OS traffic. Include DNS, TCP, UDP/QUIC, and attempts rejected by policy. Pair process or app attribution with the capture. An HTTP proxy or checking current open sockets alone will miss some attempts.
- Use browser DevTools for page and worker requests, plus app or VM traffic capture for native helpers and non-browser traffic. On desktop, use a local packet capture and OS process-level diagnostics. On mobile, observe an owned simulator or test device through a controlled network and correlate its traffic to app activity. Do not send real user data or traces to third-party services.
- Exercise online and offline launch, normal features, idle/background queues, resume, transitions back online, and optional user-initiated networking. Exercise updates and crash recovery when relevant. Record scenario duration, attribution method, findings, and gaps. A firewall can help test offline operation. A blocked attempt still counts as an attempt.
- Apply the same matrix to the final build after removal. If product requirements allow an explicit network feature, exercise it separately and verify that background activity remains within the approved scope. Check submission disclosures against the evidence for the shipping configuration.

## Record a release decision

| Build and target | Scenario and observation window | Attribution method | Attempts and data | Status |
| --- | --- | --- | --- | --- |
| Commit, artifact SHA-256, OS | Example: fresh install and first launch, two minutes | Process tree plus DNS and packet capture | Redacted destination or none observed | Verified, allowed, blocked, or pending |

Include remaining blind spots and any retained local data. Label a static-only result as static review. Use runtime observations only for the tested artifact and conditions.

Review the current store instructions using the inventory for the shipping build, including data handled by its third-party SDKs. Record which build and evidence support the submission. [Apple App Privacy Details](https://developer.apple.com/app-store/app-privacy-details/) · [Google Play SDK and Data Safety requirements](https://support.google.com/googleplay/android-developer/answer/13323374) · [Microsoft Store Policies](https://learn.microsoft.com/en-us/windows/apps/publish/store-policies)

## Process network evidence format

Use stable process identities across the capture window. For example, use a recorder's process GUID or a process ID plus a start identifier. Normalize only the observations your recorder actually collected. Preserve unsuccessful events when the recorder identifies them. Avoid putting command lines, user paths, payloads, headers, or credentials into the input.

```json
{
  "schemaVersion": 1,
  "method": "test-recorder",
  "scope": {
    "rootProcess": "app-start",
    "durationMs": 15000,
    "completeProcessTree": true,
    "protocols": ["dns", "tcp", "udp"]
  },
  "processes": [{"key": "app-start"}, {"key": "helper-start", "parent": "app-start"}],
  "events": [
    {"process": "helper-start", "protocol": "dns", "host": "service.example.invalid", "outcome": "attempted"},
    {"process": "helper-start", "protocol": "tcp", "host": "198.51.100.5", "port": 443, "outcome": "blocked"}
  ]
}
```

Use `dns`, `tcp`, `udp`, or `quic` for `protocol`. Supported outcomes are `attempted`, `established`, `blocked`, `failed`, and `resolved`. Non-DNS entries need a port. An optional `scope.artifactSha256` connects the capture to the tested build. Verify process scope and coverage before using the absence of events as release evidence.

On Windows, an existing Sysmon XML export can provide process creation, network connections, and DNS query events. Configuration and retention determine what appears in that export. An opened connection and a DNS lookup carry different evidence. Use an appropriate capture for denied connections and compare a quiet baseline with actual app scenarios. [Microsoft Sysmon documentation](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) · [OWASP mobile runtime privacy testing](https://mas.owasp.org/MASTG/tests/android/MASVS-PRIVACY/MASTG-TEST-0206/)

## Rule validation

Record positive and negative observations by evidence type. Include a runtime SDK and a development-only SDK, explicit disabled collection, harmless analytics dashboard URLs, known ingestion requests, XML and binary release manifests, and outbound attempts made by helpers. Compare scans with the same scope and rerun the labeled fixtures after changes to the catalog or rules. Publish precision, recall, and uncovered artifact types when you have a representative labeled corpus.
