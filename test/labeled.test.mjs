import assert from 'node:assert/strict';
import { mkdtemp, rm, writeFile, mkdir } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { scan } from '../scripts/scan.mjs';

const cases = [
  ['JavaScript beacon', 'app.js', 'navigator.sendBeacon("https://metrics.example.invalid/collect");', true],
  ['TypeScript vendor import', 'app.ts', 'import * as Sentry from "@sentry/browser";', true],
  ['Python SDK', 'app.py', 'import sentry_sdk\nsentry_sdk.init()', true],
  ['C# crash SDK', 'Program.cs', 'Sentry.Init(options => options.TracesSampleRate = 0.5);', true],
  ['Rust SDK init', 'main.rs', 'let _guard = sentry::init(settings);', true],
  ['Apple SDK init', 'App.swift', 'SentrySDK.start { options in }', true],
  ['Android analytics artifact', 'build.gradle', 'implementation("com.google.firebase:firebase-analytics:22.0.0")', true],
  ['Java telemetry event', 'App.java', 'analytics.logEvent("test", bundle);', true],
  ['Vendor pixel host', 'app.html', '<img src="https://pixel.doubleclick.net/track">', true],
  ['Runtime npm dependency', 'package.json', '{"dependencies":{"posthog-js":"4.1.0"}}', true],
  ['Endpoint config', '.env', 'SENTRY_DSN=https://example.invalid/1', true],
  ['Active Android collection setting', 'AndroidManifest.xml', '<manifest xmlns:a="http://schemas.android.com/apk/res/android"><application><meta-data a:name="firebase_analytics_collection_enabled" a:value="true"/></application></manifest>', true],
  ['Health check', 'app.js', 'fetch("https://api.example.invalid/status");', false],
  ['Ordinary analytics dashboard link', 'app.html', '<a href="https://example.invalid/admin/analytics">Dashboard</a>', false],
  ['Outlined future change in a C# comment', 'Program.cs', '// Sentry.Init();', false],
  ['Python comment', 'app.py', '# import sentry_sdk', false],
  ['Commented script embed', 'app.html', '<!-- <script src="https://www.googletagmanager.com/tag.js"></script> -->', false],
  ['Generic telemetry interface', 'Program.cs', 'interface ITelemetryClient {}', false],
  ['Development-only dependency', 'package-lock.json', '{"packages":{"node_modules/posthog-js":{"version":"4.1.0","dev":true}}}', false],
  ['Disabled console collector', '.env', 'SENTRY_DSN=""', false],
  ['Local collector', 'app.js', 'fetch("http://127.0.0.1:9000/collect");', false],
  ['Apple explicit no tracking', 'PrivacyInfo.xcprivacy', '<?xml version="1.0"?><plist><dict><key>NSPrivacyTracking</key><false/></dict></plist>', false],
  ['MSIX capability without traffic evidence', 'AppxManifest.xml', '<Package><Capabilities><Capability Name="internetClient"/></Capabilities></Package>', false],
  ['Android disabled collection setting', 'AndroidManifest.xml', '<manifest xmlns:a="http://schemas.android.com/apk/res/android"><application><meta-data a:name="firebase_analytics_collection_enabled" a:value="false"/></application></manifest>', false],
];

test('labeled high-gate regression matrix across eight source and package ecosystems', async t => {
  const root = await mkdtemp(join(tmpdir(), 'telemetry-labeled-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const metrics = { truePositive: 0, falsePositive: 0, trueNegative: 0, falseNegative: 0 };
  const differences = [];
  for (const [index, [label, file, source, positive]] of cases.entries()) {
    const dir = join(root, String(index));
    await mkdir(dir);
    await writeFile(join(dir, file), source);
    const report = await scan(dir);
    assert.equal(report.coverage.incomplete, false, label);
    const detected = report.counts.high > 0;
    if (detected !== positive) differences.push({ label, positive, seen: report.findings.map(item => item.rule) });
    metrics[positive ? detected ? 'truePositive' : 'falseNegative' : detected ? 'falsePositive' : 'trueNegative']++;
  }
  t.diagnostic(`Controlled fixture results ${JSON.stringify(metrics)}`);
  assert.deepEqual(differences, []);
});
