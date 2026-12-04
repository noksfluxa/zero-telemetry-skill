import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdir, mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { scan } from '../scripts/scan.mjs';

const root = fileURLToPath(new URL('../', import.meta.url));
const scanner = join(root, 'scripts', 'scan.mjs');
const installer = join(root, 'scripts', 'install.mjs');
const run = (script, ...args) => spawnSync(process.execPath, [script, ...args], { encoding: 'utf8', timeout: 10_000 });

async function workspace(t) {
  const path = await mkdtemp(join(tmpdir(), 'privacy audit test '));
  t.after(() => rm(path, { recursive: true, force: true }));
  return path;
}

test('the high gate catches the sample telemetry and the cleaned fixture passes strict mode', () => {
  const before = run(scanner, join(root, 'examples', 'before'), '--json', '--fail-on', 'high');
  const after = run(scanner, join(root, 'examples', 'after'), '--json', '--fail-on', 'review', '--fail-on-incomplete');
  assert.equal(before.status, 2, before.stderr);
  assert.equal(after.status, 0, after.stderr);
  assert.deepEqual(JSON.parse(before.stdout).counts, { high: 1, review: 3, excepted: 0 });
  assert.deepEqual(JSON.parse(after.stdout).counts, { high: 0, review: 0, excepted: 0 });
});

test('detects dependencies, mobile flags, escaped URLs and device IDs without leaking literal URLs or tokens', async t => {
  const dir = await workspace(t);
  await writeFile(join(dir, 'pnpm-lock.yaml'), '"@sentry/browser@9.0.0":\n  resolution: https://registry.npmjs.org/package/-/package.tgz\n');
  await writeFile(join(dir, 'AndroidManifest.xml'), '<manifest xmlns:android="http://schemas.android.com/apk/res/android"><uses-permission android:name="android.permission.INTERNET" /></manifest>');
  await writeFile(join(dir, 'Preferences.plist'), Buffer.from('\uFEFF<key>NSPrivacyTracking</key>\n<true/>', 'utf16le'));
  await writeFile(join(dir, 'release.env'), 'SENTRY_DSN=https://private-secret@ingest.sentry.io/123?token=hide-me\n');
  await writeFile(join(dir, 'main.kt'), 'val device = ANDROID_ID\n');
  await writeFile(join(dir, 'settings.json'), '{"remote":"https:\\/\\/fonts.gstatic.com\\/font.woff2"}');
  await writeFile(join(dir, 'app.js'), 'const health = "http://127.0.0.1:9000/collect";\n');
  const report = await scan(dir);
  const byFile = Object.groupBy(report.findings, item => item.path);
  assert.deepEqual(byFile['pnpm-lock.yaml'].map(item => item.rule), ['telemetry-sdk']);
  assert.deepEqual(byFile['AndroidManifest.xml'].map(item => item.rule), ['network-capability']);
  assert.equal(byFile['Preferences.plist'][0].rule, 'network-capability');
  assert.equal(byFile['main.kt'][0].rule, 'device-identifier');
  assert.equal(byFile['settings.json'][0].rule, 'remote-asset');
  assert.equal(byFile['app.js'], undefined);
  assert.doesNotMatch(JSON.stringify(report), /private-secret|hide-me|https:\/\//);
});

test('exceptions survive line movement and stop matching changed code', async t => {
  const dir = await workspace(t);
  const file = join(dir, 'app.js');
  const line = 'const telemetryUrl = "https://ingest.sentry.io/collect";';
  await writeFile(file, line);
  const initial = await scan(dir);
  const [{ rule, path, fingerprint }] = initial.findings;
  const policy = { version: 1, exceptions: [{ rule, path, fingerprint, reason: 'Reviewed fixture only.' }] };
  await writeFile(join(dir, '.zero-telemetry.json'), JSON.stringify(policy));
  await writeFile(file, `\n\n${line}`);
  const moved = await scan(dir);
  assert.deepEqual(moved.counts, { high: 0, review: 0, excepted: 1 });
  assert.equal(moved.findings[0].line, 3);
  await writeFile(file, line.replace('/collect', '/telemetry'));
  const changed = await scan(dir);
  assert.equal(changed.counts.high, 1);
  assert.equal(changed.unusedExceptions.length, 1);
  assert.equal(run(scanner, dir, '--fail-on', 'high').status, 2);
});

test('reports scan gaps and includes generated release content on request', async t => {
  const dir = await workspace(t);
  await mkdir(join(dir, 'dist'));
  await writeFile(join(dir, 'dist', 'app.js'), 'navigator.sendBeacon("https://events.example.invalid/collect")');
  await writeFile(join(dir, 'app.js'), '// ordinary source '.repeat(64));
  await writeFile(join(dir, 'helper.dll'), Buffer.alloc(20));
  const result = run(scanner, dir, '--max-file-bytes', '100', '--json', '--fail-on-incomplete');
  assert.equal(result.status, 3, result.stderr);
  assert.deepEqual(JSON.parse(result.stdout).coverage.skipped, { opaque: 1, oversized: 1, 'no-text-files': 1 });
  const withRelease = await scan(dir, { includeGenerated: true });
  assert.equal(withRelease.counts.high, 1);
  assert.equal(withRelease.findings[0].path, 'dist/app.js');
});

test('keeps executable URL evidence while dropping regex literals and passive website metadata', async t => {
  const root = await workspace(t);
  const rows = {
    'app.tsx': 'const path = window.location.pathname.replace(/\\/+$/, "");\nconst href = "//example.invalid/a";\nsetData({"@context":"https://schema.org"});',
    'app.html': '<link rel="canonical" href="https://site.invalid/"><script src=//cdn.example.invalid/init.js></script>\n' +
      '<meta content="https://site.invalid/" property="og:url">\n' +
      '<link rel="canonical" href="https://site.invalid/" data-endpoint="https://analytics.google.com/collect">',
    'sitemap.xml': '<loc>https://site.invalid/privacy</loc>',
    '_headers': 'Content-Security-Policy: default-src https://site.invalid; report-uri https://report.example.invalid/receive',
  };
  for (const [file, text] of Object.entries(rows)) await writeFile(join(root, file), text);
  const scanResult = await scan(root);
  assert.deepEqual(scanResult.findings.map(({ path, line, rule }) => ({ path, line, rule })), [
    { path: 'app.html', line: 3, rule: 'telemetry-endpoint' },
    { path: '_headers', line: 1, rule: 'external-url' },
    { path: 'app.html', line: 1, rule: 'remote-asset' },
    { path: 'app.tsx', line: 2, rule: 'external-url' },
  ]);
});

test('updates an existing skill with a separate, complete backup', async t => {
  const root = await workspace(t);
  const parent = join(root, '.agents');
  const skill = join(parent, 'skills', 'zero-telemetry-skill');
  assert.equal(run(installer, '--agent', 'codex', '--root', root).status, 0);
  await writeFile(join(skill, 'notes.txt'), 'Local audit notes');
  const previous = await readFile(join(skill, 'SKILL.md'), 'utf8');
  const update = run(installer, '--agent', 'codex', '--root', root, '--update');
  assert.equal(update.status, 0, update.stderr);
  const [backup] = (await readdir(parent)).filter(name => name.startsWith('zero-telemetry-backup-'));
  assert.ok(backup);
  assert.equal(await readFile(join(parent, backup, 'zero-telemetry-skill', 'notes.txt'), 'utf8'), 'Local audit notes');
  assert.equal(await readFile(join(skill, 'SKILL.md'), 'utf8'), previous);
  await assert.rejects(readFile(join(skill, 'notes.txt')), { code: 'ENOENT' });
  await writeFile(join(skill, 'SKILL.md'), '---\nname: another-skill\n---\n');
  const unrelated = run(installer, '--root', root, '--update');
  assert.equal(unrelated.status, 1);
  assert.match(unrelated.stderr, /different name/);
  assert.equal(await readFile(join(skill, 'SKILL.md'), 'utf8'), '---\nname: another-skill\n---\n');
});

test('installs a self-contained skill and preserves an existing install', async t => {
  const dir = await workspace(t);
  await writeFile(join(dir, 'app.js'), 'navigator.sendBeacon("https://tracking.example.invalid/collect")');
  for (const [agent, folder] of [['codex', '.agents'], ['claude', '.claude']]) {
    const installed = run(installer, '--root', dir, '--agent', agent);
    assert.equal(installed.status, 0, installed.stderr);
    const skill = join(dir, folder, 'skills', 'zero-telemetry-skill');
    const manifest = await readFile(join(skill, 'SKILL.md'), 'utf8');
    assert.match(manifest, /^---\r?\nname: zero-telemetry-skill\r?\n/);
    assert.ok((await readFile(join(skill, 'references', 'audit.md'), 'utf8')).length > 0);
    const scanned = run(join(skill, 'scripts', 'scan.mjs'), dir, '--fail-on', 'high', '--json');
    assert.equal(scanned.status, 2, scanned.stderr);
    assert.equal(JSON.parse(scanned.stdout).coverage.scannedFiles, 1);
    assert.equal(run(installer, '--root', dir, '--agent', agent).status, 1);
    assert.equal(await readFile(join(skill, 'SKILL.md'), 'utf8'), manifest);
  }
});
