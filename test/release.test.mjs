import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { deflateRawSync } from 'node:zlib';
import { scan, toSarif } from '../scripts/scan.mjs';

const cli = fileURLToPath(new URL('../scripts/scan.mjs', import.meta.url));
const run = (...args) => spawnSync(process.execPath, [cli, ...args], { encoding: 'utf8', timeout: 10_000 });

async function fixture(t) {
  const root = await mkdtemp(join(tmpdir(), 'zero telemetry release '));
  t.after(() => rm(root, { recursive: true, force: true }));
  return root;
}

function checksum(data) {
  let crc = 0xffffffff;
  for (const byte of data) {
    crc ^= byte;
    for (let bit = 0; bit < 8; bit++) crc = (crc >>> 1) ^ ((crc & 1) ? 0xedb88320 : 0);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function zip(entries) {
  const locals = [];
  const directory = [];
  let at = 0;
  for (const [name, data] of entries) {
    const encoded = Buffer.from(name);
    const compressed = deflateRawSync(data);
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50);
    local.writeUInt16LE(8, 8);
    local.writeUInt32LE(checksum(data), 14);
    local.writeUInt32LE(compressed.length, 18);
    local.writeUInt32LE(data.length, 22);
    local.writeUInt16LE(encoded.length, 26);
    locals.push(local, encoded, compressed);
    const row = Buffer.alloc(46);
    row.writeUInt32LE(0x02014b50);
    row.writeUInt16LE(8, 10);
    row.writeUInt32LE(checksum(data), 16);
    row.writeUInt32LE(compressed.length, 20);
    row.writeUInt32LE(data.length, 24);
    row.writeUInt16LE(encoded.length, 28);
    row.writeUInt32LE(at, 42);
    directory.push(row, encoded);
    at += local.length + encoded.length + compressed.length;
  }
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50);
  end.writeUInt16LE(entries.length, 8);
  end.writeUInt16LE(entries.length, 10);
  end.writeUInt32LE(directory.reduce((sum, entry) => sum + entry.length, 0), 12);
  end.writeUInt32LE(at, 16);
  return Buffer.concat([...locals, ...directory, end]);
}

test('scans nested ZIP packages and UTF-16 binary signals without extracting data', async t => {
  const root = await fixture(t);
  const file = join(root, 'store upload.msixupload');
  const child = zip([
    ['AppxManifest.xml', Buffer.from('<Package xmlns="https://schema.invalid/v1"><Capability Name="internetClient" /></Package>')],
    ['client.dll', Buffer.from('\0\0https://sentry.io/private-path?secret=fixture\0WinHttpSendRequest\0', 'utf16le')],
    ['../escaped.js', Buffer.from('telemetry.track(42)')],
  ]);
  await writeFile(file, zip([['release.msix', child]]));
  const report = await scan(file, { artifacts: true });
  assert.equal(report.coverage.archives, 2);
  assert.equal(report.coverage.binaryFiles, 1);
  assert.equal(report.coverage.skipped['unsafe-entry'], 1);
  assert.deepEqual(new Set(report.findings.map(row => row.rule)), new Set(['network-capability', 'telemetry-endpoint', 'binary-network']));
  assert.equal(report.counts.high, 0);
  assert.doesNotMatch(JSON.stringify(report), /private-path|secret=fixture|schema\.invalid|escaped\.js/);
  const sarif = toSarif(report);
  const result = sarif.runs[0].results.find(row => row.ruleId === 'binary-network');
  assert.equal(result.locations[0].physicalLocation.artifactLocation.uri, 'store%20upload.msixupload');
  assert.match(result.message.text, /release\.msix!\/client\.dll/);
});

test('suppresses namespace and disabled EventSource noise without discarding real markup resources', async t => {
  const root = await fixture(t);
  await mkdir(join(root, 'bin', 'Debug'), { recursive: true });
  await writeFile(join(root, 'bin', 'Debug', 'generated.js'), 'telemetry.track(42)');
  await writeFile(join(root, 'bin', 'cli.mjs'), 'fetch("https://example.invalid/inventory");');
  await writeFile(join(root, 'view.axaml'), '<Image xmlns="https://github.com/avaloniaui" Source="https://cdn.example.invalid/photo.png" />');
  await writeFile(join(root, 'runtime.runtimeconfig.json'), '{"System.Diagnostics.Tracing.EventSource.IsSupported": false}');
  const report = await scan(root);
  assert.equal(report.counts.high, 0);
  assert.deepEqual(report.findings.map(row => [row.path, row.rule]), [['bin/cli.mjs', 'external-url'], ['bin/cli.mjs', 'network-api'], ['view.axaml', 'remote-asset']]);
  assert.equal((await scan(root, { includeGenerated: true })).counts.high, 1);
});

test('gates new occurrences relative to a source baseline and keeps the whole report', async t => {
  const root = await fixture(t);
  const path = join(root, 'app.js');
  const baseline = join(root, 'baseline.json');
  await writeFile(path, 'telemetry.track(42);');
  await writeFile(baseline, JSON.stringify(await scan(root)));
  await writeFile(path, '\ntelemetry.track(42);\n');
  const prior = run(root, '--baseline', baseline, '--fail-on', 'high', '--json');
  assert.equal(prior.status, 0, prior.stderr);
  assert.equal(JSON.parse(prior.stdout).counts.high, 1);
  await writeFile(path, '\ntelemetry.track(42);\ntelemetry.track(42);\n');
  const fresh = run(root, '--baseline', baseline, '--fail-on', 'high', '--json');
  assert.equal(fresh.status, 2, fresh.stderr);
  assert.equal(JSON.parse(fresh.stdout).newCounts.high, 1);
});

test('summarizes HAR capture without retaining query strings, headers, payloads, or plain destinations by default', async t => {
  const root = await fixture(t);
  const path = join(root, 'capture.har');
  const rows = [
    ['https://app.example.invalid/home', 200], ['http://127.0.0.1:8080/api', 200],
    ['https://user:password@relay.example.invalid/v1/metrics?key=secret', 0],
  ].map(([url, status]) => ({ request: { url, headers: [{ name: 'Authorization', value: 'fixture-token' }], postData: 'body-secret' }, response: { status } }));
  await writeFile(path, JSON.stringify({ log: { entries: rows } }));
  const runResult = run('--har', path, '--allow-origin', 'https://app.example.invalid', '--fail-on-external', '--json');
  assert.equal(runResult.status, 2, runResult.stderr);
  assert.doesNotMatch(runResult.stdout, /body-secret|password|secret|fixture-token|example\.invalid|127\.0\.0\.1/);
  assert.deepEqual(JSON.parse(runResult.stdout).counts, { entries: 3, ignored: 0, invalid: 0, loopback: 1, allowed: 1, external: 1, telemetry: 1, unsuccessful: 1 });
  const visible = run('--har', path, '--show-origins', '--json');
  assert.match(visible.stdout, /https:\/\/relay\.example\.invalid/);
  assert.doesNotMatch(visible.stdout, /\/v1\/metrics|password|secret/);
});
