import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { scan } from '../scripts/scan.mjs';
import { summarizeSysmon } from '../scripts/events.mjs';
import { isLoopback } from '../scripts/rules.mjs';

const cli = fileURLToPath(new URL('../scripts/scan.mjs', import.meta.url));
const run = (...args) => spawnSync(process.execPath, [cli, ...args], { encoding: 'utf8', timeout: 10_000 });

async function workspace(t) {
  const root = await mkdtemp(join(tmpdir(), 'telemetry-evidence-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  return root;
}

test('classifies exact localhost forms and gates external DNS names sharing the 127 prefix', async t => {
  for (const host of ['127.2.3.4', 'LOCALHOST.', 'build.localhost', '[::1]', '::ffff:127.0.0.2']) assert.equal(isLoopback(host), true, host);
  for (const host of ['127.collector.invalid', '0.0.0.0', '[::]', 'localhost.invalid', '10.0.0.1', 'fe80::1%eth0']) assert.equal(isLoopback(host), false, host);
  const root = await workspace(t);
  const capture = join(root, 'release.har');
  await writeFile(capture, JSON.stringify({ log: { entries: [
    { request: { url: 'https://127.collector.invalid/collect?q=private' }, response: { status: 400 } },
    { request: { url: 'http://127.0.0.1:4321/' }, response: { status: 200 } },
  ] } }));
  const gate = run('--har', capture, '--fail-on-external', '--json');
  assert.equal(gate.status, 2, gate.stderr);
  assert.equal(JSON.parse(gate.stdout).counts.loopback, 1);
  assert.doesNotMatch(gate.stdout, /collector|private/);
});

test('checks exact resolved SDK identities and scopes across npm, NuGet and CycloneDX', async t => {
  const root = await workspace(t);
  const files = {
    'package-lock.json': { packages: { 'node_modules/@sentry/node': { version: '10.1.0' },
      'node_modules/posthog-node': { version: '5.2.0', dev: true }, 'node_modules/sentry-like-name': { version: '1.0.0' } } },
    'App.deps.json': { runtimeTarget: { name: 'net10.0/win-x64' }, targets: { 'net10.0/win-x64': {
      'Sentry/5.16.0': { runtime: { 'lib/net10.0/Sentry.dll': {} } }, 'Rollbar/1.0.0': { compile: {} },
    }, ignored: { 'Rollbar/2.0.0': { runtime: { 'Rollbar.dll': {} } } } } },
    'bom.json': { bomFormat: 'CycloneDX', components: [{ purl: 'pkg:maven/io.sentry/sentry-android@8.0.0' },
      { purl: 'pkg:npm/posthog-js@4.0.0', scope: 'excluded' }] },
  };
  for (const [path, value] of Object.entries(files)) await writeFile(join(root, path), JSON.stringify(value));
  const result = await scan(root);
  assert.equal(result.coverage.structuredFiles, 3);
  assert.deepEqual(result.counts, { high: 2, review: 2, excepted: 0 });
  assert.deepEqual(result.findings.map(item => [item.evidence.component, item.evidence.scope]).sort(), [
    ['@sentry/node', 'runtime-lockfile'], ['io.sentry:sentry-android', 'sbom-inventory'], ['posthog-node', 'development'], ['sentry', 'runtime-manifest'],
  ]);
});

// Generated with Python plistlib from a plain privacy declaration dictionary.
const privacyPlist = Buffer.from('YnBsaXN0MDDUAQIDBAUIDA1fEBZOU0FwcFRyYW5zcG9ydFNlY3VyaXR5XxAbTlNQcml2YWN5Q29sbGVjdGVkRGF0YVR5cGVzXxARTlNQcml2YWN5VHJhY2tpbmdfEBhOU1ByaXZhY3lUcmFja2luZ0RvbWFpbnPRBgdfEBZOU0FsbG93c0FyYml0cmFyeUxvYWRzCKEJ0QoLXxAaTlNQcml2YWN5Q29sbGVjdGVkRGF0YVR5cGVXRXhhbXBsZQmhDl8QF2ZpeHR1cmUtcHJpdmF0ZS5pbnZhbGlkCBEqSFx3epOUlpm2vr/BAAAAAAAAAQEAAAAAAAAADwAAAAAAAAAAAAAAAAAAANs=', 'base64');

function axmlFixture() {
  const strings = ['manifest', 'uses-permission', 'name', 'android.permission.INTERNET', 'http://schemas.android.com/apk/res/android'];
  const poolParts = strings.map(text => Buffer.concat([Buffer.from([text.length, text.length]), Buffer.from(text), Buffer.from([0])]));
  const pool = Buffer.alloc(28 + strings.length * 4 + poolParts.reduce((size, part) => size + part.length, 0));
  pool.writeUInt16LE(1);
  pool.writeUInt16LE(28, 2);
  pool.writeUInt32LE(pool.length, 4);
  pool.writeUInt32LE(strings.length, 8);
  pool.writeUInt32LE(0x100, 16);
  const base = 28 + strings.length * 4;
  pool.writeUInt32LE(base, 20);
  let offset = 0;
  for (const [i, part] of poolParts.entries()) {
    pool.writeUInt32LE(offset, 28 + i * 4);
    part.copy(pool, base + offset);
    offset += part.length;
  }
  function start(name, attrs) {
    const result = Buffer.alloc(36 + (attrs ? 20 : 0));
    result.writeUInt16LE(0x102);
    result.writeUInt16LE(16, 2);
    result.writeUInt32LE(result.length, 4);
    result.writeUInt32LE(attrs ? 3 : 1, 8);
    result.writeUInt32LE(0xffffffff, 12);
    result.writeUInt32LE(0xffffffff, 16);
    result.writeUInt32LE(name, 20);
    result.writeUInt16LE(20, 24);
    result.writeUInt16LE(20, 26);
    result.writeUInt16LE(Number(attrs), 28);
    if (attrs) {
      result.writeUInt32LE(4, 36);
      result.writeUInt32LE(2, 40);
      result.writeUInt32LE(0xffffffff, 44);
      result.writeUInt16LE(8, 48);
      result[51] = 3;
      result.writeUInt32LE(3, 52);
    }
    return result;
  }
  const header = Buffer.alloc(8);
  function end(name) {
    const node = Buffer.alloc(24);
    node.writeUInt16LE(0x103);
    node.writeUInt16LE(16, 2);
    node.writeUInt32LE(24, 4);
    node.writeUInt32LE(0xffffffff, 16);
    node.writeUInt32LE(name, 20);
    return node;
  }
  const nodes = [pool, start(0, false), start(1, true), end(1), end(0)];
  header.writeUInt16LE(3);
  header.writeUInt16LE(8, 2);
  header.writeUInt32LE(8 + nodes.reduce((sum, node) => sum + node.length, 0), 4);
  return Buffer.concat([header, ...nodes]);
}

test('reads binary Apple and Android release manifests and redacts declaration values', async t => {
  const root = await workspace(t);
  const apple = join(root, 'PrivacyInfo.xcprivacy');
  const android = join(root, 'AndroidManifest.xml');
  await writeFile(apple, privacyPlist);
  const app = axmlFixture();
  await writeFile(android, app);
  const mobile = await scan(root, { artifacts: true });
  assert.deepEqual(mobile.counts, { high: 0, review: 4, excepted: 0 });
  assert.equal(mobile.coverage.structuredFiles, 2);
  assert.equal(mobile.coverage.incomplete, false);
  assert.doesNotMatch(JSON.stringify(mobile), /fixture-private|NSAllowsArbitraryLoads/);
  const one = await scan(android, { artifacts: true, sha256: true });
  assert.equal(one.artifact.sha256, createHash('sha256').update(app).digest('hex'));
  assert.equal(one.findings[0].evidence.value, 'android.permission.INTERNET');
  assert.equal(one.findings[0].line, 3);
  await writeFile(android, app.subarray(0, app.length - 1));
  const corrupt = await scan(android, { artifacts: true });
  assert.equal(corrupt.coverage.skipped['invalid-structured-metadata'], 1);
});

test('retains source destination evidence while ignoring comments and explicitly disabled collection', async t => {
  const root = await workspace(t);
  await writeFile(join(root, 'main.ts'), [
    '// navigator.sendBeacon("https://comment.invalid/collect")',
    'const service = "https://app.invalid/dashboard/analytics";',
    'fetch(service); /* telemetry.track("ignored") */',
    'const opts = { FirebaseCrashlyticsCollectionEnabled: false };',
  ].join('\n'));
  const result = await scan(root);
  assert.equal(result.counts.high, 0);
  const edge = result.findings.find(row => row.rule === 'network-destination-binding');
  assert.equal(edge.line, 3);
  assert.equal(edge.evidence.bindingLine, 2);
  assert.ok(result.findings.some(row => row.rule === 'possible-telemetry-path'));
  assert.ok(result.findings.every(row => row.line !== 1));
  assert.doesNotMatch(JSON.stringify(result), /app\.invalid|comment\.invalid/);
});

test('gates blocked helper traffic by process identity and marks weak evidence coverage', async t => {
  const root = await workspace(t);
  const file = join(root, 'observed.json');
  const capture = {
    schemaVersion: 1, method: 'test-recorder', processes: [{ key: 'app-start' }, { key: 'helper-1', parent: 'app-start' }, { key: 'unrelated' }],
    scope: { rootProcess: 'app-start', protocols: ['dns', 'tcp'], completeProcessTree: true, durationMs: 2_000 },
    events: [{ process: 'helper-1', protocol: 'dns', host: 'ingest.sentry.io', outcome: 'attempted' },
      { process: 'helper-1', protocol: 'tcp', host: '198.51.100.5', port: 443, outcome: 'blocked' },
      { process: 'app-start', protocol: 'tcp', host: '127.0.0.1', port: 4321, outcome: 'established' },
      { process: 'unrelated', protocol: 'tcp', host: 'unrelated.invalid', port: 80, outcome: 'established' }],
  };
  await writeFile(file, JSON.stringify(capture));
  const result = run('--events', file, '--fail-on-external', '--json');
  assert.equal(result.status, 2, result.stderr);
  assert.doesNotMatch(result.stdout, /sentry\.io|198\.51\.100/);
  const report = JSON.parse(result.stdout);
  assert.equal(report.counts.external, 2);
  assert.equal(report.counts.blockedOrFailed, 1);
  assert.equal(report.counts.outsideProcessTree, 1);
  assert.equal(run('--events', file, '--fail-on-incomplete', '--json').status, 3);
});

test('imports Sysmon process creation and outbound events, excluding inbound connections', () => {
  const app = '{11111111-1111-1111-1111-111111111111}';
  const child = '{22222222-2222-2222-2222-222222222222}';
  const row = (id, fields) => `<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Microsoft-Windows-Sysmon"/><EventID>${id}</EventID></System><EventData>${Object.entries(fields).map(([key,value]) => `<Data Name="${key}">${value}</Data>`).join('')}</EventData></Event>`;
  const report = summarizeSysmon(row(1, { ProcessGuid: app }) + row(1, { ProcessGuid: child, ParentProcessGuid: app }) +
    row(22, { ProcessGuid: child, QueryName: 'sdk.invalid', QueryStatus: 1 }) +
    row(3, { ProcessGuid: child, Initiated: 'false' }) +
    row(3, { ProcessGuid: child, Initiated: 'true', Protocol: 'tcp', DestinationPort: '443', DestinationIp: '198.51.100.5' }), { processKey: app });
  assert.equal(report.counts.external, 2);
  assert.equal(report.counts.blockedOrFailed, 1);
  assert.equal(report.sysmon.ignored, 1);
  assert.ok(report.coverageGaps.includes('process-tree-unconfirmed'));
});
