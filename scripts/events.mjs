import { createHash } from 'node:crypto';
import { isIP } from 'node:net';
import { domainToASCII } from 'node:url';
import { isLoopback, isTelemetryUrl } from './rules.mjs';

const keyPattern = /^[\w.:-]{1,120}$/;
const transports = new Set(['dns', 'tcp', 'udp', 'quic']);
const outcomes = new Set(['attempted', 'established', 'blocked', 'failed', 'resolved']);

function normalizeHost(value) {
  if (typeof value !== 'string' || value.length > 253 || /[\s/%?#@\\]/.test(value)) return null;
  const host = value.toLowerCase().replace(/\.$/, '').replace(/^\[([^\]]+)\]$/, '$1');
  if (isIP(host) === 6) return new URL(`http://[${host}]/`).hostname;
  if (isIP(host) === 4) return host;
  const ascii = domainToASCII(host);
  if (!ascii || !ascii.split('.').every(label => /^[a-z\d](?:[a-z\d-]{0,61}[a-z\d])?$/.test(label))) return null;
  return ascii;
}

export function summarizeEvents(report, { allowHosts = [], showOrigins = false, processKey } = {}) {
  if (report?.schemaVersion !== 1 || !Array.isArray(report.events) || report.events.length > 100_000 ||
      !Array.isArray(report.processes) || report.processes.length > 20_000 || typeof report.method !== 'string' || !keyPattern.test(report.method)) {
    throw new Error('Expected a version 1 process network evidence file');
  }
  const permitted = new Set(allowHosts.map(value => {
    const host = normalizeHost(value);
    if (!host) throw new Error('--allow-host accepts exact DNS names or IP addresses');
    return host;
  }));
  const processes = new Map();
  const children = new Map();
  for (const item of report.processes) {
    if (typeof item?.key !== 'string' || !keyPattern.test(item.key) || processes.has(item.key) ||
        (item.parent !== undefined && (typeof item.parent !== 'string' || !keyPattern.test(item.parent) || item.parent === item.key))) {
      throw new Error('Invalid process identity in evidence');
    }
    processes.set(item.key, item);
    if (item.parent) {
      if (!children.has(item.parent)) children.set(item.parent, []);
      children.get(item.parent).push(item.key);
    }
  }
  const requested = processKey ?? report.scope?.rootProcess;
  const selected = new Set();
  if (requested !== undefined) {
    if (!processes.has(requested)) throw new Error('Requested process identity is missing from the evidence');
    const pending = [requested];
    while (pending.length) {
      const key = pending.pop();
      if (selected.has(key)) throw new Error('Process ancestry contains a cycle');
      selected.add(key);
      for (const child of children.get(key) ?? []) pending.push(child);
    }
  }
  const counts = { records: report.events.length, outsideProcessTree: 0, invalid: 0, external: 0, allowed: 0, loopback: 0,
    telemetryLike: 0, blockedOrFailed: 0, dns: 0, tcp: 0, udp: 0, quic: 0 };
  const byHost = new Map();
  for (const event of report.events) {
    if (!processes.has(event?.process) || !transports.has(event.protocol) || !outcomes.has(event.outcome)) { counts.invalid++; continue; }
    if (requested !== undefined && !selected.has(event.process)) { counts.outsideProcessTree++; continue; }
    const host = normalizeHost(event.host);
    if (!host || (event.protocol !== 'dns' && (!Number.isInteger(event.port) || event.port < 1 || event.port > 65535))) {
      counts.invalid++;
      continue;
    }
    const access = isLoopback(host) ? 'loopback' : permitted.has(host) ? 'allowed' : 'external';
    const eventLooksLikeTelemetry = isTelemetryUrl(new URL(`https://${host}/`), false);
    const blocked = ['blocked', 'failed'].includes(event.outcome);
    counts[access]++;
    counts[event.protocol]++;
    if (eventLooksLikeTelemetry) counts.telemetryLike++;
    if (blocked) counts.blockedOrFailed++;
    const row = byHost.get(host) ?? { id: createHash('sha256').update(host).digest('hex').slice(0, 16),
      ...(showOrigins && { host }), access, events: 0, telemetryLike: 0, blockedOrFailed: 0, protocols: new Set() };
    row.events++;
    if (eventLooksLikeTelemetry) row.telemetryLike++;
    if (blocked) row.blockedOrFailed++;
    row.protocols.add(event.protocol);
    byHost.set(host, row);
  }
  const protocolCoverage = Array.isArray(report.scope?.protocols) ? [...new Set(report.scope.protocols.filter(item => transports.has(item)))].sort() : [];
  const durationMs = report.scope?.durationMs;
  const sha = report.scope?.artifactSha256;
  const gaps = [];
  if (requested === undefined || report.scope?.completeProcessTree !== true) gaps.push('process-tree-unconfirmed');
  if (!['dns', 'tcp', 'udp'].every(protocol => protocolCoverage.includes(protocol))) gaps.push('transport-coverage-unconfirmed');
  if (counts.invalid) gaps.push('invalid-records');
  if (!Number.isSafeInteger(durationMs) || durationMs <= 0) gaps.push('capture-duration-unconfirmed');
  return { schemaVersion: 1, kind: 'process-network-evidence', method: report.method,
    scope: { processes: requested === undefined ? processes.size : selected.size, protocols: protocolCoverage,
      ...(Number.isSafeInteger(durationMs) && durationMs > 0 && { durationMs }),
      ...(typeof sha === 'string' && /^[a-f0-9]{64}$/i.test(sha) && { artifactSha256: sha.toLowerCase() }) },
    coverageGaps: gaps, counts, destinationCount: byHost.size,
    destinations: [...byHost.values()].sort((a, b) => b.telemetryLike - a.telemetryLike || b.events - a.events || a.id.localeCompare(b.id, 'en'))
      .slice(0, 1000).map(row => ({ ...row, protocols: [...row.protocols].sort() })) };
}

const unescapeXml = text => text.replace(/&(amp|lt|gt|apos|quot);/g, (_, key) => ({ amp: '&', lt: '<', gt: '>', apos: "'", quot: '"' })[key]);
const guid = value => typeof value === 'string' && /^\{?[a-f\d]{8}(?:-[a-f\d]{4}){3}-[a-f\d]{12}\}?$/i.test(value)
  ? value.replace(/[{}]/g, '').toLowerCase() : undefined;

export function summarizeSysmon(xml, options = {}) {
  const processes = new Map();
  const events = [];
  let first = Infinity;
  let last = -Infinity;
  let records = 0;
  let ignored = 0;
  let invalid = 0;
  const protocols = new Set();
  for (const match of xml.matchAll(/<Event(?:\s[^<>]*)?>([\s\S]*?)<\/Event>/g)) {
    if (++records > 100_000) throw new Error('Sysmon export exceeds the event limit');
    const body = match[1];
    if (!/<Provider\b[^>]*\bName\s*=\s*(["'])Microsoft-Windows-Sysmon\1/i.test(body)) { ignored++; continue; }
    const id = /<EventID(?:\s[^>]*)?>(\d+)<\/EventID>/.exec(body)?.[1];
    if (!['1', '3', '22'].includes(id)) { ignored++; continue; }
    const data = Object.create(null);
    for (const match of body.matchAll(/<Data\s+Name\s*=\s*(["'])([A-Za-z]+)\1[^>]*>([^<]*)<\/Data>/g)) data[match[2]] = unescapeXml(match[3]);
    const key = guid(data.ProcessGuid);
    if (!key) { invalid++; continue; }
    const date = Date.parse(/<TimeCreated\b[^>]*\bSystemTime\s*=\s*(["'])([^"']+)\1/.exec(body)?.[2] ?? '');
    if (Number.isFinite(date)) { first = Math.min(first, date); last = Math.max(last, date); }
    if (id === '1') {
      const parent = guid(data.ParentProcessGuid);
      processes.set(key, { key, ...(parent && !/^0{8}-0{4}-0{4}-0{4}-0{12}$/.test(parent) && { parent }) });
      continue;
    }
    if (id === '3' && data.Initiated?.toLowerCase() !== 'true') { ignored++; continue; }
    if (!processes.has(key)) processes.set(key, { key });
    if (id === '22') {
      protocols.add('dns');
      events.push({ process: key, protocol: 'dns', host: data.QueryName,
        outcome: data.QueryStatus === '0' ? 'resolved' : data.QueryStatus ? 'failed' : 'attempted' });
    } else {
      const protocol = data.Protocol?.toLowerCase();
      const host = normalizeHost(data.DestinationHostname) ?? data.DestinationIp;
      if (transports.has(protocol)) protocols.add(protocol);
      events.push({ process: key, protocol, host, port: Number(data.DestinationPort), outcome: 'established' });
    }
  }
  if (!records) throw new Error('Expected a Sysmon XML event export');
  const processKey = options.processKey === undefined ? undefined : guid(options.processKey);
  if (options.processKey !== undefined && !processKey) throw new Error('Select a Sysmon ProcessGuid');
  const result = summarizeEvents({ schemaVersion: 1, method: 'sysmon-xml', processes: [...processes.values()], events,
    scope: { protocols: [...protocols], durationMs: last - first, completeProcessTree: false } }, { ...options, processKey });
  if (invalid) result.coverageGaps.push('invalid-sysmon-events');
  return { ...result, sysmon: { scanned: records, ignored, invalid } };
}
