#!/usr/bin/env node
import { copyFile, cp, lstat, mkdir, mkdtemp, readFile, rename, rm, rmdir } from 'node:fs/promises';
import { homedir } from 'node:os';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';

const agents = {
  codex: { project: '.agents', user: '.agents' },
  claude: { project: '.claude', user: '.claude' },
  copilot: { project: '.github', user: '.copilot' },
  cursor: { project: '.cursor', user: '.cursor' },
  gemini: { project: '.gemini', user: '.gemini' },
  grok: { project: '.grok', user: '.grok' },
};
const name = 'zero-telemetry-skill';
const choices = Object.keys(agents).join('|');
const source = fileURLToPath(new URL('../', import.meta.url));

async function populate(target) {
  await copyFile(join(source, 'LICENSE'), join(target, 'LICENSE'));
  await copyFile(join(source, 'NOTICE'), join(target, 'NOTICE'));
  await cp(join(source, 'references'), join(target, 'references'), { recursive: true, errorOnExist: true, force: false });
  await cp(join(source, 'scripts'), join(target, 'scripts'), { recursive: true, errorOnExist: true, force: false,
    filter: path => path !== join(source, 'scripts', 'install.mjs') });
  await copyFile(join(source, 'SKILL.md'), join(target, 'SKILL.md'));
}

async function find(path) {
  try { return await lstat(path); }
  catch (error) { if (error.code === 'ENOENT') return null; throw error; }
}

async function replace(target, agentDir) {
  const entry = join(target, 'SKILL.md');
  if (!(await find(target))?.isDirectory() || !(await find(entry))?.isFile()) throw new Error('Update requires an existing regular skill directory');
  const header = /^---\r?\n([\s\S]*?)\r?\n---\s*(?:\r?\n|$)/.exec(await readFile(entry, 'utf8'))?.[1];
  if (!header || !/^name:\s*zero-telemetry-skill\s*$/m.test(header)) throw new Error('Existing skill has a different name');
  const staging = await mkdtemp(join(agentDir, '.zero-telemetry-stage-'));
  try {
    await populate(staging);
    const backupRoot = await mkdtemp(join(agentDir, 'zero-telemetry-backup-'));
    const backup = join(backupRoot, name);
    try { await rename(target, backup); }
    catch (error) { await rmdir(backupRoot); throw error; }
    try { await rename(staging, target); }
    catch (error) {
      try { await rename(backup, target); await rmdir(backupRoot); }
      catch { throw new Error(`Update failed. The previous skill is preserved at ${backup}`, { cause: error }); }
      throw error;
    }
    return backup;
  } finally { await rm(staging, { recursive: true, force: true }); }
}

async function main(args) {
  const { values } = parseArgs({ args, options: { agent: { type: 'string', default: 'codex' },
    scope: { type: 'string', default: 'project' }, root: { type: 'string' }, update: { type: 'boolean' }, help: { type: 'boolean', short: 'h' } } });
  if (values.help) {
    console.log(`Usage: zero-telemetry-install [--agent ${choices}] [--scope project|user] [--root PROJECT] [--update]`);
    return;
  }
  if (!Object.hasOwn(agents, values.agent)) throw new Error(`Choose --agent ${choices}`);
  if (!['project', 'user'].includes(values.scope)) throw new Error('--scope must be project or user');
  if (values.root !== undefined && (!values.root.trim() || values.scope === 'user')) throw new Error('--root is for a project path');
  const root = values.scope === 'user' ? homedir() : resolve(values.root ?? '.');
  const agentDir = join(root, agents[values.agent][values.scope]);
  const parent = join(agentDir, 'skills');
  const target = join(parent, name);
  const lock = join(agentDir, '.zero-telemetry-install-lock');
  await mkdir(parent, { recursive: true });
  try { await mkdir(lock); }
  catch (error) {
    if (error.code === 'EEXIST') throw new Error(`An install lock already exists at ${lock}`);
    throw error;
  }
  try {
    if (await find(target)) {
      if (!values.update) throw new Error(`Skill folder already exists at ${target}. Use --update to keep a backup and replace it.`);
      const backup = await replace(target, agentDir);
      console.log(`Updated ${target}\nPrevious installation: ${backup}`);
    } else {
      await mkdir(target);
      try { await populate(target); }
      catch (error) { await rm(target, { recursive: true, force: true }); throw error; }
      console.log(`Installed ${target}`);
    }
  } finally { await rmdir(lock); }
  console.log('Start a new agent session and ask it to use zero-telemetry-skill.');
}

try { await main(process.argv.slice(2)); }
catch (error) { console.error(`zero-telemetry-install: ${error.message}`); process.exitCode = 1; }
