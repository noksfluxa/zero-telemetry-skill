import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { access, mkdtemp, mkdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('../../', import.meta.url));
const npmCli = process.env.npm_execpath;
assert.ok(npmCli, 'Run this check with npm run test:package');

function run(command, args, options = {}) {
  const result = spawnSync(command, args, { cwd: root, encoding: 'utf8', timeout: 60_000, windowsHide: true, ...options });
  assert.equal(result.status, 0, result.error?.message ?? (result.stderr || result.stdout));
  return result.stdout;
}

const npm = (...args) => run(process.execPath, [npmCli, '--offline', ...args]);
const temp = await mkdtemp(join(tmpdir(), 'zero telemetry package '));
try {
  const prefix = join(temp, 'installed prefix');
  const project = join(prefix, 'sample project');
  await mkdir(project, { recursive: true });
  await writeFile(join(project, 'index.html'), '<title>Local example</title>');
  const [pack] = JSON.parse(npm('pack', '--ignore-scripts', '--json', '--pack-destination', temp));
  assert.ok(pack.files.some(file => file.path === 'NOTICE'), 'Package must include NOTICE');
  npm('install', '--global', '--ignore-scripts', '--no-audit', '--no-fund', '--prefix', prefix, join(temp, pack.filename));
  const win = process.platform === 'win32';
  const cli = (command, args) => win
    ? run(process.env.ComSpec ?? 'cmd.exe', ['/d', '/c', `${command}.cmd ${args.map(arg => `"${arg}"`).join(' ')}`], { cwd: prefix, windowsVerbatimArguments: true })
    : run(join(prefix, 'bin', command), args, { cwd: prefix });
  const flags = ['sample project', '--fail-on', 'review', '--fail-on-incomplete', '--json'];
  const paths = { codex: '.agents', claude: '.claude', copilot: '.github', cursor: '.cursor', gemini: '.gemini', grok: '.grok' };
  for (const [agent, base] of Object.entries(paths)) {
    cli('zero-telemetry-install', ['--agent', agent, '--root', 'sample project']);
    await access(join(project, base, 'skills', 'zero-telemetry-skill', 'SKILL.md'));
    await access(join(project, base, 'skills', 'zero-telemetry-skill', 'NOTICE'));
  }
  const installed = join(project, '.agents', 'skills', 'zero-telemetry-skill', 'scripts', 'scan.mjs');
  for (const stdout of [cli('zero-telemetry', flags), run(process.execPath, [installed, ...flags], { cwd: prefix })]) {
    const report = JSON.parse(stdout);
    assert.equal(report.coverage.scannedFiles, 1);
    assert.equal(report.counts.review, 0);
  }
  console.log(`Installed ${pack.filename} offline and exercised the CLI and six skill installers.`);
} finally { await rm(temp, { recursive: true, force: true, maxRetries: 3 }); }
