#!/usr/bin/env node
import { createHash } from 'node:crypto';
import { lstat, open, opendir, realpath } from 'node:fs/promises';
import { basename, extname, join, relative, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import { isLoopback, isTelemetryUrl, rules, scanLine } from './rules.mjs';
import { binaryStrings, walkArchive } from './artifacts.mjs';
import { summarizeHar } from './har.mjs';
import { auditStructured, structuredKind } from './structured.mjs';
import { destinationBindings, sourceLines } from './source.mjs';
import { summarizeEvents, summarizeSysmon } from './events.mjs';

const sourceExtensions = new Set(('js jsx mjs cjs ts tsx mts cts vue svelte astro css scss sass less html htm xhtml svg ' +
  'py rb go rs swift m mm h hh hpp c cc cpp cxx kt kts java dart cs fs vb lua php ex exs gd gdscript sh ps1 bat cmd ' +
  'razor cshtml xaml axaml xml json jsonc toml yaml yml plist xcprivacy entitlements properties ini conf cfg env rc webmanifest config manifest nuspec strings').split(' '));
const manifestNames = /^(?:package(?:-lock)?\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.ya?ml|bun\.lockb?|cargo\.(?:toml|lock)|pyproject\.toml|requirements[^/]*\.txt|pipfile(?:\.lock)?|uv\.lock|poetry\.lock|gemfile(?:\.lock)?|podfile(?:\.lock)?|package\.resolved|packages\.lock\.json|project\.assets\.json|gradle\.lockfile|go\.(?:mod|sum)|pubspec\.(?:ya?ml|lock)|composer\.(?:json|lock))$/;
const dependencyExtensions = /\.(?:[a-z]*proj|props|targets|gradle|podspec)$/;
const namedConfig = /^(?:\.env(?:\..*)?|\.npmrc|\.yarnrc|dockerfile(?:\..*)?|makefile|cmakelists\.txt|\.htaccess|_headers|_redirects)$/;
const archiveExtensions = /\.(?:apk|aab|ipa|aar|jar|zip|appx|msix|appxbundle|msixbundle|msixupload|nupkg|whl|xpi|vsix)$/;
const opaqueExtensions = /\.(?:macho|exe|dll|elf|dylib|so(?:\.\d+)*|a|lib|wasm|dex|class|node|pak|asar)$/;
const skippedDirs = new Set(['.git', '.hg', '.svn', 'node_modules', '.venv', 'venv', '.gradle', '.gitbook',
  '.agents', '.claude', '.copilot', '.cursor', '.gemini', '.grok', 'pods', '.dart_tool', '.idea', '.vs', '__pycache__']);
const generatedDirs = new Set(['build', 'dist', 'out', 'target', 'obj', 'deriveddata', 'coverage', 'artifacts', '.next', '.nuxt', '.output', '.build']);
const maxFindings = 2000;
const maxEntries = 200_000;
const maxBytes = 256 * 1024 * 1024;
const policyName = '.zero-telemetry.json';
const ruleIds = new Set(rules.map(rule => rule.id));

function classify(path) {
  const name = basename(path).toLowerCase();
  const lower = path.toLowerCase();
  const documentation = /(?:^|\/)(?:legal|licenses?|notices?|docs|documentation)(?:\/|$)/.test(lower);
  if (name === policyName) return null;
  if (archiveExtensions.test(name)) return documentation ? null : 'archive';
  if (opaqueExtensions.test(name) || /(?:^|\/)contents\/macos\/[^/]+$/.test(lower)) return 'binary';
  if (name === 'bun.lockb') return 'opaque';
  if (structuredKind(path)) return 'metadata';
  if (documentation && /\.(?:html?|xhtml|css|svg)$/.test(name)) return 'documentation';
  if (manifestNames.test(name) || dependencyExtensions.test(name)) return 'dependency';
  if (!sourceExtensions.has(extname(name).slice(1)) && !namedConfig.test(name)) return null;
  return /(?:^|\/)(?:__tests__|test|tests|testdata|fixtures|spec|specs|docs)(?:\/|$)|\.(?:test|spec)\.[^/]+$|(?:^|\/)test_[^/]+\.py$/.test(path.toLowerCase())
    ? 'test' : 'source';
}

function decodeText(bytes) {
  if (bytes.subarray(0, 6).toString() === 'bplist') return { skipped: 'opaque' };
  let encoding = 'utf-8';
  if (bytes[0] === 0xff && bytes[1] === 0xfe) encoding = 'utf-16le';
  else if (bytes[0] === 0xfe && bytes[1] === 0xff) encoding = 'utf-16be';
  else if (bytes.includes(0)) return { skipped: 'opaque' };
  try { return { text: new TextDecoder(encoding, { fatal: true }).decode(bytes) }; }
  catch { return { skipped: 'encoding' }; }
}

async function readBounded(path, maxSize, raw = false) {
  const file = await open(path);
  try {
    const stat = await file.stat();
    if (!stat.isFile()) return { skipped: 'special' };
    if (stat.size > maxSize) return { skipped: 'oversized' };
    const data = Buffer.alloc(stat.size + 1);
    let used = 0;
    while (used < data.length) {
      const { bytesRead } = await file.read(data, used, data.length - used, used);
      if (bytesRead === 0) break;
      used += bytesRead;
    }
    if (used !== stat.size) return { skipped: 'changed' };
    const bytes = data.subarray(0, used);
    return { ...(raw ? { bytes } : decodeText(bytes)), size: used };
  } finally {
    await file.close();
  }
}

const policyKey = ({ path, rule, fingerprint }) => `${path}\0${rule}\0${fingerprint}`;

async function loadPolicy(root, policyFile) {
  const path = policyFile ? resolve(policyFile) : join(root, policyName);
  let result;
  try {
    const info = await lstat(path);
    if (!info.isFile()) throw new Error('Policy must be a regular file');
    result = await readBounded(path, 1024 * 1024);
  } catch (error) {
    if (!policyFile && error.code === 'ENOENT') return new Map();
    throw error;
  }
  if (result.skipped) throw new Error(`Cannot read exception policy (${result.skipped})`);
  let config;
  try { config = JSON.parse(result.text); } catch { throw new Error('Exception policy must be valid JSON'); }
  if (config?.version !== 1 || !Array.isArray(config.exceptions)) throw new Error('Expected an exception policy with version 1 and an exceptions array');
  const exceptions = new Map();
  for (const entry of config.exceptions) {
    if (typeof entry?.path !== 'string' || entry.path.includes('\\') || entry.path.includes(':') ||
        entry.path.includes('\0') || entry.path.split('/').some(part => !part || part === '.' || part === '..') ||
        !ruleIds.has(entry.rule) || typeof entry.fingerprint !== 'string' || !/^[a-f0-9]{24}$/.test(entry.fingerprint) ||
        typeof entry.reason !== 'string' || !entry.reason.trim() || entry.reason.length > 500) {
      throw new Error('Each exception needs an exact relative path, rule, 24-digit fingerprint, and review reason');
    }
    const key = policyKey(entry);
    if (exceptions.has(key)) throw new Error('Duplicate exception in policy');
    exceptions.set(key, entry);
  }
  return exceptions;
}

async function loadBaseline(path, scope) {
  if (!path) return null;
  const absolute = resolve(path);
  if (!(await lstat(absolute)).isFile()) throw new Error('Baseline must be a regular JSON file');
  const result = await readBounded(absolute, 16 * 1024 ** 2);
  if (result.skipped) throw new Error(`Cannot read baseline (${result.skipped})`);
  let report;
  try { report = JSON.parse(result.text); } catch { throw new Error('Baseline must be valid JSON'); }
  if (report?.schemaVersion !== 1 || report.omittedFindings !== 0 || !Array.isArray(report.findings) || report.findings.length > maxFindings) {
    throw new Error('Expected a complete version 1 --json finding list as the baseline');
  }
  if (report.scope && Object.entries(scope).some(([key, value]) => report.scope[key] !== value)) throw new Error('Baseline scan scope differs from this run');
  const keys = new Map();
  for (const row of report.findings) {
    if (!row || typeof row.path !== 'string' || typeof row.fingerprint !== 'string' || typeof row.rule !== 'string') {
      throw new Error('Invalid finding in baseline');
    }
    if (row.excepted) continue;
    const key = policyKey(row);
    keys.set(key, (keys.get(key) ?? 0) + 1);
  }
  return keys;
}

const relativePath = (root, file) => relative(root, file).split(sep).join('/');
const compareText = (a, b) => a < b ? -1 : Number(a > b);

export async function scan(directory, { includeGenerated = false, artifacts = false, maxFileBytes = 8 * 1024 * 1024, policy, baseline, sha256 = false } = {}) {
  const target = resolve(directory);
  const targetInfo = await lstat(target);
  const direct = !targetInfo.isDirectory();
  if (direct && (!artifacts || !targetInfo.isFile() || !['archive', 'binary', 'metadata'].includes(classify(basename(target))))) {
    throw new Error('Expected a project directory or a supported binary, manifest, or ZIP package with --artifacts');
  }
  if (sha256 && !direct) throw new Error('--sha256 requires a single artifact');
  const scope = { artifacts: Boolean(artifacts), includeGenerated: Boolean(includeGenerated), maxFileBytes, direct };
  const root = direct ? resolve(target, '..') : target;
  const exceptions = await loadPolicy(root, policy);
  const prior = await loadBaseline(baseline, scope);
  const usedExceptions = new Set();
  const prioritized = { high: [], review: [], excepted: [] };
  const counts = { high: 0, review: 0, excepted: 0 };
  const newCounts = { high: 0, review: 0 };
  const coverage = { scannedFiles: 0, binaryFiles: 0, archives: 0, structuredFiles: 0, structuredRecords: 0, scannedBytes: 0, ignoredDirectories: 0, ignoredOtherFiles: 0,
    skipped: {}, samples: [], incomplete: false };
  const addSkip = (reason, path) => {
    coverage.skipped[reason] = (coverage.skipped[reason] ?? 0) + 1;
    if (coverage.samples.length < 30) coverage.samples.push({ reason, path });
    coverage.incomplete = true;
  };
  const byRule = new Map(rules.map(rule => [rule.id, rule]));
  function addFinding(rule, source, path, context, location, seen, evidence) {
    const severity = ['test', 'binary', 'documentation'].includes(context) ||
      ['development', 'optional', 'peer', 'sbom-inventory', 'excluded'].includes(evidence?.scope) ? 'review' : rule.severity;
    if (evidence?.scope === 'excluded') return;
    const fingerprint = createHash('sha256').update(source).digest('hex').slice(0, 24);
    const finding = { path, ...location, rule: rule.id, severity, context, fingerprint, message: rule.message, ...(evidence && { evidence }) };
    const key = policyKey(finding);
    if (seen?.has(key)) return;
    seen?.add(key);
    const exception = exceptions.get(key);
    if (exception) usedExceptions.add(key);
    const bucket = exception ? 'excepted' : severity;
    counts[bucket]++;
    const reportFinding = { ...finding, excepted: Boolean(exception) };
    if (prior && !exception) {
      const remaining = prior.get(key) ?? 0;
      if (remaining) prior.set(key, remaining - 1);
      else newCounts[severity]++;
      reportFinding.baseline = remaining ? 'existing' : 'new';
    }
    if (prioritized[bucket].length < maxFindings) prioritized[bucket].push(reportFinding);
  }

  function record(text, context, path, location, seen) {
    const matched = scanLine(text, context, path);
    if (!matched.length) return;
    for (const rule of matched) addFinding(rule, text.trim(), path, context, location, seen,
      context === 'binary' ? { kind: 'compiled-string' } : undefined);
  }

  function inspect(result, path, context) {
    if (result.skipped) { addSkip(result.skipped, path); return; }
    coverage.scannedBytes += result.size;
    if (context === 'metadata') {
      let audit;
      try { audit = auditStructured(structuredKind(path), result.bytes); }
      catch { addSkip('invalid-structured-metadata', path); return; }
      const seen = new Set();
      coverage.structuredFiles++;
      coverage.structuredRecords += audit.examined;
      if (result.bytes.subarray(0, 6).toString('ascii') !== 'bplist' && result.bytes[0] !== 3) coverage.scannedFiles++;
      let digest;
      for (const item of audit.records) {
        if (item.evidence.kind === 'manifest' && !digest) digest = createHash('sha256').update(result.bytes).digest('hex');
        addFinding(byRule.get(item.rule), `${item.key}${item.evidence.kind === 'manifest' ? `:${digest}` : ''}`, path, context,
          item.line ? { line: item.line } : {}, seen, item.evidence);
      }
      return;
    }
    if (context === 'binary') {
      coverage.binaryFiles++;
      const seen = new Set();
      // Bound signal lookups while preserving the byte locations of inspected strings.
      let count = 0;
      for (const { offset, value } of binaryStrings(result.bytes)) {
        if (++count > 500_000) { addSkip('binary-string-limit', path); break; }
        record(value, context, path, { offset }, seen);
      }
      return;
    }
    coverage.scannedFiles++;
    let line = 0;
    const lines = sourceLines(result.text, path);
    for (const text of lines) record(text, context, path, { line: ++line });
    if (context === 'source') {
      for (const edge of destinationBindings(lines, path)) {
        let url;
        try { url = new URL(edge.url); } catch { continue; }
        if (isLoopback(url.hostname)) continue;
        addFinding(byRule.get('network-destination-binding'), `${edge.call}:${edge.url}`, path, context, { line: edge.callLine }, undefined,
          { kind: 'source-binding', call: edge.call, bindingLine: edge.line, telemetryLike: isTelemetryUrl(url) });
      }
    }
  }

  const maxRemaining = () => Math.min(maxFileBytes, maxBytes - coverage.scannedBytes);
  let archiveEntries = 0;
  async function inspectArchive(input, path, depth = 0) {
    if (depth >= 2) { addSkip('archive-depth', path); return; }
    try {
      await walkArchive(input, async (entry, read) => {
        if (++archiveEntries > maxEntries) throw new Error('archive-entry-limit');
        const inner = `${path}!/${entry.name}`;
        if (entry.unsafeName) { addSkip('unsafe-entry', path); return; }
        if (entry.symlink) { addSkip('symlink', inner); return; }
        const context = classify(entry.name);
        if (!context) { coverage.ignoredOtherFiles++; return; }
        if (context === 'opaque') { addSkip('opaque', inner); return; }
        const limit = maxRemaining();
        if (entry.size > limit) { addSkip('oversized', inner); return; }
        let bytes;
        try { bytes = await read(limit); } catch { addSkip('unreadable-entry', inner); return; }
        if (context === 'archive') {
          coverage.scannedBytes += bytes.length;
          await inspectArchive(bytes, inner, depth + 1);
          return;
        }
        inspect({ ...(['binary', 'metadata'].includes(context) ? { bytes } : decodeText(bytes)), size: bytes.length }, inner, context);
      });
      coverage.archives++;
    } catch (error) {
      addSkip(error.message === 'archive-entry-limit' ? 'archive-entry-limit' : 'unreadable-archive', path);
    }
  }

  async function inspectFile(file, path) {
    if ((policy && file === resolve(policy)) || (baseline && file === resolve(baseline))) return;
    const context = classify(path);
    if (context === null) { coverage.ignoredOtherFiles++; return; }
    if (context === 'opaque' || (!artifacts && ['binary', 'archive'].includes(context))) { addSkip('opaque', path); return; }
    if (context === 'archive') { await inspectArchive(file, path); return; }
    let result;
    try { result = await readBounded(file, maxRemaining(), ['binary', 'metadata'].includes(context)); }
    catch { addSkip('unreadable', path); return; }
    inspect(result, path, context);
  }

  if (direct) await inspectFile(target, basename(target));
  const pending = direct ? [] : [root];
  let entries = 0;
  walk: while (pending.length) {
    const dir = pending.pop();
    let stream;
    try { stream = await opendir(dir); }
    catch { addSkip('unreadable', relativePath(root, dir)); continue; }
    try {
      for await (const entry of stream) {
        if (++entries > maxEntries || coverage.scannedBytes >= maxBytes) {
          addSkip('scan-limit', relativePath(root, dir) || '.');
          break walk;
        }
        const file = join(dir, entry.name);
        const path = relativePath(root, file);
        if (entry.isDirectory()) {
          const name = entry.name.toLowerCase();
          const dotnetOutput = basename(dir).toLowerCase() === 'bin' && ['debug', 'release'].includes(name);
          const copilotSkills = name === 'skills' && basename(dir).toLowerCase() === '.github';
          if (skippedDirs.has(name) || copilotSkills || (!includeGenerated && (generatedDirs.has(name) || dotnetOutput))) coverage.ignoredDirectories++;
          else pending.push(file);
          continue;
        }
        if (entry.isSymbolicLink()) { addSkip('symlink', path); continue; }
        if (!entry.isFile()) { addSkip('special', path); continue; }
        await inspectFile(file, path);
      }
    } catch (error) {
      if (!error.code?.startsWith('E')) throw error;
      addSkip('unreadable', relativePath(root, dir));
    }
  }
  if (!coverage.scannedFiles && !coverage.binaryFiles && !coverage.structuredFiles) addSkip('no-text-files', '.');
  const findings = [...prioritized.high, ...prioritized.review, ...prioritized.excepted].slice(0, maxFindings);
  findings.sort((a, b) => Number(a.excepted) - Number(b.excepted) || compareText(a.severity, b.severity) ||
    compareText(a.path, b.path) || (a.line ?? a.offset ?? 0) - (b.line ?? b.offset ?? 0) || compareText(a.rule, b.rule));
  const unusedExceptions = [...exceptions].filter(([key]) => !usedExceptions.has(key))
    .map(([, { path, rule, fingerprint }]) => ({ path, rule, fingerprint }));
  let artifact;
  if (sha256) {
    const handle = await open(target, 'r');
    try {
      const before = await handle.stat();
      if (!before.isFile() || before.size !== targetInfo.size || before.mtimeMs !== targetInfo.mtimeMs) throw new Error('Artifact changed during the scan');
      const hash = createHash('sha256');
      for await (const chunk of handle.createReadStream({ autoClose: false })) hash.update(chunk);
      const after = await handle.stat();
      if (after.size !== before.size || after.mtimeMs !== before.mtimeMs) throw new Error('Artifact changed during hashing');
      artifact = { name: basename(target), bytes: after.size, sha256: hash.digest('hex') };
    } finally { await handle.close(); }
  }
  return { schemaVersion: 1, scope, counts, ...(artifact && { artifact }), ...(prior && { newCounts }), coverage, findings,
    omittedFindings: counts.high + counts.review + counts.excepted - findings.length, unusedExceptions };
}

export function toSarif(report) {
  return { version: '2.1.0', $schema: 'https://json.schemastore.org/sarif-2.1.0.json', runs: [{
    tool: { driver: { name: 'Zero Telemetry', rules: rules.map(rule => ({ id: rule.id, shortDescription: { text: rule.message } })) } },
    invocations: [{ executionSuccessful: true, properties: { coverage: report.coverage, omittedFindings: report.omittedFindings } }],
    results: report.findings.filter(item => !item.excepted).map(item => {
      const archive = item.path.indexOf('!/');
      const relative = archive < 0 ? item.path : item.path.slice(0, archive);
      const physicalLocation = { artifactLocation: { uri: relative.split('/').map(encodeURIComponent).join('/') } };
      if (archive < 0 && item.line) physicalLocation.region = { startLine: item.line };
      if (archive < 0 && item.offset !== undefined) physicalLocation.region = { byteOffset: item.offset };
      const extra = item.line ? `, line ${item.line}` : item.offset !== undefined ? `, byte ${item.offset}` : '';
      const message = archive >= 0 ? ` Archive entry ${item.path.slice(archive + 2)}${extra}.` : '';
      return { ruleId: item.rule, level: item.severity === 'high' ? 'error' : 'warning',
        message: { text: item.message + message }, locations: [{ physicalLocation }],
        partialFingerprints: { evidenceHash: item.fingerprint },
        ...(item.evidence && { properties: { evidence: item.evidence } }),
        ...(item.baseline && { baselineState: item.baseline === 'new' ? 'new' : 'unchanged' }) };
    }),
  }] };
}

const help = `Audit a project for hidden telemetry. Node.js 22+.

Usage: zero-telemetry [project-or-artifact] [--json|--sarif] [--fail-on high|review]
                      [--artifacts] [--include-generated] [--fail-on-incomplete]
                      [--max-file-bytes N] [--policy PATH] [--baseline REPORT.json] [--sha256]
       zero-telemetry --har FILE [--allow-origin ORIGIN ...] [--show-origins] [--fail-on-external] [--json]
       zero-telemetry --events FILE [--process KEY] [--allow-host HOST ...] [--fail-on-external] [--fail-on-incomplete] [--json]
       zero-telemetry --sysmon EXPORT.xml [--process GUID] [--allow-host HOST ...] [--fail-on-external] [--json]

The default project is the current directory. The scanner prints file and line locations
without source excerpts or literal URLs. Exit codes: 0 scanned, 1 error,
2 requested finding threshold met, 3 requested coverage threshold met.`;

function show(report) {
  const { counts, coverage, findings, omittedFindings, unusedExceptions } = report;
  console.log(`${counts.high} high · ${counts.review} review · ${counts.excepted} excepted · ${coverage.scannedFiles} text files scanned`);
  if (coverage.binaryFiles || coverage.archives) console.log(`${coverage.binaryFiles} binaries inspected for readable strings · ${coverage.archives} archives inspected`);
  if (coverage.structuredFiles) console.log(`${coverage.structuredFiles} structured metadata files · ${coverage.structuredRecords} records examined`);
  if (report.artifact) console.log(`Artifact SHA-256  ${report.artifact.sha256}`);
  if (report.newCounts) console.log(`New findings  ${report.newCounts.high} high · ${report.newCounts.review} review`);
  for (const item of findings) {
    const location = item.line !== undefined ? `:${item.line}` : item.offset !== undefined ? `@${item.offset}` : '';
    console.log(`${item.excepted ? 'excepted' : item.severity}  ${JSON.stringify(item.path)}${location}  ${item.rule} [${item.fingerprint}]`);
    console.log(`  ${item.message}`);
    if (item.evidence?.component) console.log(`  ${item.evidence.ecosystem} ${item.evidence.component} ${item.evidence.version ?? ''} (${item.evidence.scope})`.trimEnd());
    if (item.evidence?.field) console.log(`  ${item.evidence.platform} ${item.evidence.field} ${item.evidence.value ?? ''}`.trimEnd());
  }
  if (omittedFindings) console.log(`${omittedFindings} additional findings omitted from the output.`);
  if (coverage.incomplete) console.log(`Coverage gaps  ${JSON.stringify(coverage.skipped)}`);
  if (coverage.ignoredDirectories) console.log(`${coverage.ignoredDirectories} dependency, tool, or generated directories excluded by scope.`);
  if (unusedExceptions.length) console.log(`${unusedExceptions.length} exceptions did not match this scan. Review the policy.`);
  console.log('Static scan complete. Verify runtime traffic on the signed release build.');
}

async function main(args) {
  const { values, positionals } = parseArgs({ args, allowPositionals: true, options: {
    help: { type: 'boolean', short: 'h' }, json: { type: 'boolean' }, 'fail-on': { type: 'string' },
    'fail-on-incomplete': { type: 'boolean' }, 'include-generated': { type: 'boolean' },
    'max-file-bytes': { type: 'string' }, policy: { type: 'string' }, baseline: { type: 'string' },
    artifacts: { type: 'boolean' }, sarif: { type: 'boolean' }, har: { type: 'string' }, sha256: { type: 'boolean' },
    'allow-origin': { type: 'string', multiple: true }, 'show-origins': { type: 'boolean' }, 'fail-on-external': { type: 'boolean' },
    events: { type: 'string' }, sysmon: { type: 'string' }, process: { type: 'string' }, 'allow-host': { type: 'string', multiple: true },
  } });
  if (values.help) { console.log(help); return; }
  if (positionals.length > 1) throw new Error('Expected one project or artifact path');
  if (values.har !== undefined || values.events !== undefined || values.sysmon !== undefined) {
    const har = values.har !== undefined;
    const sysmon = values.sysmon !== undefined;
    const incompatible = ['sarif', 'artifacts', 'include-generated', 'fail-on', 'max-file-bytes', 'policy', 'baseline', 'sha256',
      ...(har ? ['events', 'sysmon', 'fail-on-incomplete', 'process', 'allow-host'] : ['allow-origin', ...(sysmon ? ['events'] : [])])];
    if (positionals.length || incompatible.some(key => values[key] !== undefined)) throw new Error('Capture inputs require matching capture options');
    const input = values.har ?? values.events ?? values.sysmon;
    const path = resolve(input);
    if (!input.trim() || !(await lstat(path)).isFile()) throw new Error('Expected a regular capture file');
    const result = await readBounded(path, 32 * 1024 ** 2);
    if (result.skipped) throw new Error(`Cannot read capture (${result.skipped})`);
    let report;
    if (sysmon) report = summarizeSysmon(result.text, { allowHosts: values['allow-host'], showOrigins: values['show-origins'], processKey: values.process });
    else {
      let archive;
      try { archive = JSON.parse(result.text); } catch { throw new Error('Capture must be valid JSON'); }
      report = har ? summarizeHar(archive, { allowOrigins: values['allow-origin'], showOrigins: values['show-origins'] }) :
        summarizeEvents(archive, { allowHosts: values['allow-host'], showOrigins: values['show-origins'], processKey: values.process });
    }
    if (values.json) console.log(JSON.stringify(report, null, 2));
    else if (har) {
      const { counts } = report;
      console.log(`${counts.external} external · ${counts.allowed} allowed · ${counts.loopback} loopback · ${counts.telemetry} telemetry-like requests`);
      for (const row of report.destinations) console.log(`  ${row.scope}  ${row.origin ?? row.id}  ${row.requests} requests`);
      console.log(`${counts.invalid} invalid · ${counts.ignored} non-network · ${counts.unsuccessful} unsuccessful HTTP or WebSocket entries`);
    } else {
      const { counts } = report;
      console.log(`${counts.external} external events · ${counts.blockedOrFailed} blocked or failed · ${counts.outsideProcessTree} outside process scope`);
      for (const row of report.destinations) console.log(`  ${row.access}  ${row.host ?? row.id}  ${row.events} (${row.protocols.join(', ')})`);
      if (report.coverageGaps.length) console.log(`Coverage gaps  ${report.coverageGaps.join(', ')}`);
    }
    if (values['fail-on-external'] && report.counts.external) process.exitCode = 2;
    else if ((values['fail-on-external'] && (report.counts.invalid || report.sysmon?.invalid)) ||
             (values['fail-on-incomplete'] && report.coverageGaps?.length)) process.exitCode = 3;
    return;
  }
  if (values['allow-origin'] || values['allow-host'] || values.process || values['show-origins'] || values['fail-on-external']) throw new Error('Capture options require --har, --events, or --sysmon');
  if (values.json && values.sarif) throw new Error('Choose one output format');
  const threshold = values['fail-on'];
  if (threshold !== undefined && !['high', 'review'].includes(threshold)) throw new Error('--fail-on must be high or review');
  const raw = values['max-file-bytes'];
  const maxFileBytes = raw === undefined ? undefined : Number(raw);
  if (raw !== undefined && (!/^\d+$/.test(raw) || maxFileBytes < 1 || maxFileBytes > 32 * 1024 * 1024)) {
    throw new Error('--max-file-bytes must be an integer between 1 and 33554432');
  }
  if (values.policy !== undefined && !values.policy.trim()) throw new Error('--policy requires a file path');
  if (values.baseline !== undefined && !values.baseline.trim()) throw new Error('--baseline requires a file path');
  const report = await scan(positionals[0] ?? '.', { includeGenerated: values['include-generated'],
    artifacts: values.artifacts, maxFileBytes, policy: values.policy, baseline: values.baseline, sha256: values.sha256 });
  if (values.json) console.log(JSON.stringify(report, null, 2));
  else if (values.sarif) console.log(JSON.stringify(toSarif(report), null, 2));
  else show(report);
  const gated = report.newCounts ?? report.counts;
  if (threshold && (gated.high || (threshold === 'review' && gated.review))) process.exitCode = 2;
  else if (values['fail-on-incomplete'] && report.coverage.incomplete) process.exitCode = 3;
}

// npm links executables on POSIX. Resolve that link before comparing entrypoints.
if (import.meta.main ?? (process.argv[1] && await realpath(process.argv[1]) === await realpath(fileURLToPath(import.meta.url)))) {
  try { await main(process.argv.slice(2)); }
  catch (error) { console.error(`zero-telemetry: ${error.message}`); process.exitCode = 1; }
}
