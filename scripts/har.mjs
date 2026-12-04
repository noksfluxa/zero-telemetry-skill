import { createHash } from 'node:crypto';
import { isLoopback, isTelemetryUrl } from './rules.mjs';

const networkSchemes = new Set(['http:', 'https:', 'ws:', 'wss:']);

function origin(value) {
  let url;
  try { url = new URL(value); } catch { throw new Error('--allow-origin requires an HTTP or WebSocket origin'); }
  if (!networkSchemes.has(url.protocol) || url.pathname !== '/' || url.search || url.hash || url.username || url.password) {
    throw new Error('--allow-origin requires a scheme and host, with an optional port');
  }
  return url.origin;
}

export function summarizeHar(har, { allowOrigins = [], showOrigins = false } = {}) {
  const entries = har?.log?.entries;
  if (!Array.isArray(entries) || entries.length > 100_000) throw new Error('Expected a HAR log with at most 100,000 entries');
  const allow = new Set(allowOrigins.map(origin));
  const counts = { entries: entries.length, ignored: 0, invalid: 0, loopback: 0, allowed: 0, external: 0, telemetry: 0, unsuccessful: 0 };
  const destinations = new Map();
  for (const entry of entries) {
    const raw = entry?.request?.url;
    let url;
    try { if (typeof raw === 'string') url = new URL(raw); } catch { /* counted as invalid below */ }
    if (!url) { counts.invalid++; continue; }
    if (!networkSchemes.has(url.protocol)) { counts.ignored++; continue; }
    const status = entry.response?.status;
    const unsuccessful = !Number.isInteger(status) || status <= 0 || status >= 400;
    const knownTelemetry = isTelemetryUrl(url);
    const key = url.origin;
    const scope = isLoopback(url.hostname.toLowerCase().replace(/\.$/, '')) ? 'loopback' : allow.has(key) ? 'allowed' : 'external';
    const destination = destinations.get(key) ?? {
      id: createHash('sha256').update(key).digest('hex').slice(0, 16), ...(showOrigins && { origin: key }),
      scope, requests: 0, telemetry: 0, unsuccessful: 0,
    };
    destination.requests++;
    counts[scope]++;
    if (knownTelemetry) { destination.telemetry++; counts.telemetry++; }
    if (unsuccessful) { destination.unsuccessful++; counts.unsuccessful++; }
    destinations.set(key, destination);
  }
  const ranked = [...destinations.values()].sort((a, b) => b.telemetry - a.telemetry || b.requests - a.requests || a.id.localeCompare(b.id, 'en'));
  return { schemaVersion: 1, kind: 'har-observations', counts, destinationCount: ranked.length, destinations: ranked.slice(0, 1000) };
}
