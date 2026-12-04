const androidNamespace = 'http://schemas.android.com/apk/res/android';
const maxRecords = 100_000;
const npms = new Set(['@sentry/node', '@sentry/browser', '@sentry/react', '@sentry/react-native', '@sentry/nextjs', '@sentry/electron',
  '@firebase/analytics', 'posthog-js', 'posthog-node', 'posthog-react-native', 'mixpanel-browser', 'mixpanel-node', '@amplitude/analytics-browser',
  '@amplitude/analytics-node', '@segment/analytics-next', '@segment/analytics-node', '@fingerprintjs/fingerprintjs', '@fingerprintjs/fingerprintjs-pro',
  '@bugsnag/js', '@bugsnag/react-native', 'rollbar', '@datadog/browser-rum', '@datadog/browser-logs', '@microsoft/applicationinsights-web',
  'applicationinsights', '@opentelemetry/exporter-trace-otlp-http', '@opentelemetry/exporter-trace-otlp-grpc', '@opentelemetry/exporter-metrics-otlp-http']);
const nugets = new Set(['sentry', 'sentry.aspnetcore', 'sentry.maui', 'sentry.nlog', 'sentry.serilog', 'sentry.extensions.logging',
  'microsoft.appcenter.analytics', 'microsoft.appcenter.crashes', 'microsoft.applicationinsights', 'microsoft.applicationinsights.aspnetcore',
  'opentelemetry.exporter.opentelemetryprotocol', 'opentelemetry.exporter.azuremonitor', 'azure.monitor.opentelemetry.exporter', 'rollbar', 'rollbar.netcore.aspnet']);
const mavens = new Set(['com.google.firebase:firebase-analytics', 'com.google.firebase:firebase-crashlytics', 'io.sentry:sentry-android',
  'io.sentry:sentry-android-core', 'com.mixpanel.android:mixpanel-android', 'com.amplitude:analytics-android', 'com.datadoghq:dd-sdk-android-rum']);
const isObject = value => Boolean(value && typeof value === 'object' && !Array.isArray(value));

function requireFormat(test, message = 'Malformed structured release metadata') { if (!test) throw new Error(message); }

export function structuredKind(path) {
  const name = path.replaceAll('\\', '/').split('/').at(-1).toLowerCase();
  if (name === 'androidmanifest.xml') return 'android';
  if (name === 'privacyinfo.xcprivacy' || name === 'info.plist' || name.endsWith('.entitlements')) return 'apple';
  if (['appxmanifest.xml', 'package.appxmanifest', 'package.appxmanifest.template.xml'].includes(name)) return 'msix';
  if (name.endsWith('.deps.json')) return 'dotnet';
  if (['package.json', 'package-lock.json', 'npm-shrinkwrap.json'].includes(name)) return 'npm';
  if (/^(?:bom|sbom|cyclonedx)(?:[._-][\w.-]+)?\.json$/.test(name) || /\.(?:bom|sbom|cdx)\.json$/.test(name)) return 'sbom';
  return null;
}

const metadata = (rule, key, evidence, line) => ({ rule, key, evidence, ...(line && { line }) });
const boundedId = value => typeof value === 'string' && /^[\w@./:+-]{1,160}$/.test(value) ? value : undefined;

function packageFinding(ecosystem, id, version, scope) {
  if (typeof id !== 'string') return null;
  const canonical = id.toLowerCase();
  const registry = { npm: npms, nuget: nugets, maven: mavens }[ecosystem];
  if (!registry?.has(canonical)) return null;
  const safeVersion = boundedId(version);
  const evidence = { kind: 'dependency', ecosystem, component: canonical, scope, ...(safeVersion && { version: safeVersion }) };
  return metadata('declared-sdk', `${ecosystem}:${canonical}:${safeVersion ?? ''}:${scope}`, evidence);
}

function dependencyAudit(kind, content) {
  const data = JSON.parse(content);
  requireFormat(isObject(data));
  const records = [];
  let examined = 0;
  const visit = (ecosystem, id, version, scope) => {
    requireFormat(++examined <= maxRecords, 'Structured dependency record limit exceeded');
    const item = packageFinding(ecosystem, id, version, scope);
    if (item) records.push(item);
  };
  if (kind === 'dotnet') {
    const key = data.runtimeTarget?.name;
    const release = typeof key === 'string' && Object.hasOwn(data.targets ?? {}, key) ? data.targets[key] : null;
    requireFormat(isObject(release), 'Missing .NET runtime target');
    for (const [pkg, assets] of Object.entries(release)) {
      if (!isObject(assets) || !['runtime', 'runtimeTargets', 'native'].some(key => Object.keys(assets[key] ?? {}).length)) continue;
      const slash = pkg.lastIndexOf('/');
      if (slash > 0) visit('nuget', pkg.slice(0, slash), pkg.slice(slash + 1), 'runtime-manifest');
    }
  } else if (kind === 'npm') {
    if (isObject(data.packages)) {
      for (const [path, item] of Object.entries(data.packages)) {
        const dependency = /(?:^|\/)node_modules\/((?:@[^/]+\/)?[^/]+)$/.exec(path)?.[1];
        if (dependency && isObject(item)) visit('npm', item.name ?? dependency, item.version, item.dev === true ? 'development' : item.devOptional === true ? 'optional' : 'runtime-lockfile');
      }
    } else if (data.lockfileVersion) {
      const pending = [data.dependencies ?? {}];
      while (pending.length) {
        for (const [id, item] of Object.entries(pending.pop())) {
          if (!isObject(item)) continue;
          visit('npm', id, item.version, item.dev === true ? 'development' : 'runtime-lockfile');
          if (isObject(item.dependencies)) pending.push(item.dependencies);
        }
      }
    } else {
      for (const [field, scope] of [['dependencies', 'declared-runtime'], ['devDependencies', 'development'],
        ['optionalDependencies', 'optional'], ['peerDependencies', 'peer']]) {
        for (const [id, version] of Object.entries(data[field] ?? {})) visit('npm', id, version, scope);
      }
    }
  } else {
    requireFormat(data.bomFormat === 'CycloneDX' && Array.isArray(data.components), 'Expected a CycloneDX JSON inventory');
    const pending = [...data.components];
    while (pending.length) {
      const item = pending.pop();
      requireFormat(++examined <= maxRecords, 'Component limit exceeded');
      if (!isObject(item)) continue;
      if (Array.isArray(item.components)) for (const component of item.components) pending.push(component);
      if (typeof item.purl !== 'string') continue;
      const match = /^pkg:(npm|nuget|maven)\/([^@?#]+)(?:@([^?#]+))?/.exec(item.purl);
      if (!match) continue;
      let id;
      try { id = decodeURIComponent(match[2]); } catch { continue; }
      if (match[1] === 'maven') id = id.replace('/', ':');
      const scope = item.scope === 'excluded' ? 'excluded' : item.scope === 'optional' ? 'optional' : 'sbom-inventory';
      const finding = packageFinding(match[1], id, item.version ?? match[3], scope);
      if (finding) records.push(finding);
    }
  }
  return { examined, records };
}

function binaryPlist(bytes) {
  requireFormat(bytes.length >= 40 && bytes.subarray(0, 8).toString('ascii') === 'bplist00');
  const trailer = bytes.length - 32;
  const offsetWidth = bytes[trailer + 6];
  const refWidth = bytes[trailer + 7];
  const u = (at, width, end = bytes.length) => {
    requireFormat(Number.isInteger(at) && at >= 0 && width >= 1 && width <= 8 && at <= end - width);
    let value = 0n;
    for (let i = 0; i < width; i++) value = (value << 8n) | BigInt(bytes[at + i]);
    requireFormat(value <= BigInt(Number.MAX_SAFE_INTEGER));
    return Number(value);
  };
  const count = u(trailer + 8, 8);
  const top = u(trailer + 16, 8);
  const table = u(trailer + 24, 8);
  requireFormat(count > 0 && count <= maxRecords && top < count && table >= 8 && offsetWidth > 0 && offsetWidth <= 8 &&
    refWidth > 0 && refWidth <= 8 && table + count * offsetWidth <= trailer);
  const active = new Set();
  const memo = new Map();
  let slots = 0;
  function read(id, depth = 0) {
    requireFormat(id < count && depth <= 80 && !active.has(id));
    if (memo.has(id)) return memo.get(id);
    active.add(id);
    let at = u(table + id * offsetWidth, offsetWidth, trailer);
    requireFormat(at >= 8 && at < table);
    const marker = bytes[at++];
    const kind = marker >>> 4;
    let length = marker & 15;
    let value = null;
    if ([4, 5, 6, 7, 10, 13].includes(kind) && length === 15) {
      const marker = bytes[at++];
      requireFormat((marker >>> 4) === 1);
      const width = 2 ** (marker & 15);
      length = u(at, width, table);
      at += width;
    }
    if (kind === 0) value = length === 9 ? true : length === 8 ? false : null;
    else if ([5, 6, 7].includes(kind)) {
      const width = kind === 6 ? 2 : 1;
      requireFormat(length <= (table - at) / width);
      value = new TextDecoder(kind === 6 ? 'utf-16be' : 'utf-8', { fatal: true }).decode(bytes.subarray(at, at + length * width));
    } else if (kind === 10 || kind === 13) {
      slots += length * (kind === 13 ? 2 : 1);
      requireFormat(slots <= maxRecords && length * refWidth * (kind === 13 ? 2 : 1) <= table - at);
      value = kind === 10 ? [] : Object.create(null);
      for (let i = 0; i < length; i++) {
        const ref = read(u(at + i * refWidth, refWidth, table), depth + 1);
        if (kind === 10) value.push(ref);
        else {
          requireFormat(typeof ref === 'string' && !Object.hasOwn(value, ref));
          value[ref] = read(u(at + (length + i) * refWidth, refWidth, table), depth + 1);
        }
      }
    } else requireFormat([1, 2, 3, 4, 8].includes(kind));
    memo.set(id, value);
    active.delete(id);
    return value;
  }
  return read(top);
}

const xmlEntities = { amp: '&', lt: '<', gt: '>', apos: "'", quot: '"' };
const xmlText = text => text.replace(/&(amp|lt|gt|apos|quot|#[xX][\da-fA-F]+|#\d+);/g, (all, value) => {
  if (value[0] !== '#') return xmlEntities[value];
  const number = /^#x/i.test(value) ? Number.parseInt(value.slice(2), 16) : Number(value.slice(1));
  return Number.isSafeInteger(number) && number > 0 && number <= 0x10ffff && !(number >= 0xd800 && number <= 0xdfff)
    ? String.fromCodePoint(number) : all;
});

function plistXml(text) {
  const tags = text.match(/<!--[^]*?-->|<\?[^]*?\?>|<!DOCTYPE[^>]*>|<[^>]+>|[^<]+/gi) ?? [];
  requireFormat(tags.length <= maxRecords, 'Property list token limit exceeded');
  let at = 0;
  const skip = () => { while (/^\s*$|^<\?|^<!--|^<!DOCTYPE/i.test(tags[at] ?? 'EOF')) at++; };
  function read(depth = 0) {
    requireFormat(depth < 80);
    skip();
    const opening = /^<(dict|array|key|string|true|false|date|data|integer|real)\s*(\/?)>$/.exec(tags[at++] ?? '');
    requireFormat(opening);
    const [, name, empty] = opening;
    if (name === 'true' || name === 'false') { if (!empty) requireFormat(tags[at++] === `</${name}>`); return name === 'true'; }
    if (name === 'dict' || name === 'array') {
      const collection = name === 'array' ? [] : Object.create(null);
      if (empty) return collection;
      skip();
      while (tags[at] !== `</${name}>`) {
        if (name === 'array') collection.push(read(depth + 1));
        else {
          requireFormat(/^<key\s*\/?\s*>$/.test(tags[at] ?? ''));
          const key = read(depth + 1);
          requireFormat(!Object.hasOwn(collection, key));
          collection[key] = read(depth + 1);
        }
        skip();
      }
      at++;
      return collection;
    }
    if (empty) return '';
    const value = tags[at]?.startsWith('<') ? '' : tags[at++] ?? '';
    requireFormat(tags[at++] === `</${name}>`);
    return xmlText(value);
  }
  skip();
  requireFormat(/^<plist(?:\s[^>]*)?>$/.test(tags[at++] ?? ''));
  const result = read();
  skip();
  requireFormat(tags[at++] === '</plist>');
  skip();
  requireFormat(at === tags.length);
  return result;
}

function appleAudit(values, binary) {
  requireFormat(isObject(values));
  const records = [];
  const evidence = (key, fields = {}) => ({ kind: 'manifest', platform: 'apple', encoding: binary ? 'binary-plist' : 'xml-plist', field: key, ...fields });
  for (const key of ['NSPrivacyTracking', 'com.apple.security.network.client', 'com.apple.security.network.server']) {
    if (values[key] === true) records.push(metadata(key === 'NSPrivacyTracking' ? 'privacy-declaration' : 'network-capability', key, evidence(key)));
  }
  for (const key of ['NSPrivacyTrackingDomains', 'NSPrivacyCollectedDataTypes', 'NSPrivacyAccessedAPITypes']) {
    if (Array.isArray(values[key]) && values[key].length) records.push(metadata('privacy-declaration', key, evidence(key, { entries: values[key].length })));
  }
  if (typeof values.NSUserTrackingUsageDescription === 'string' && values.NSUserTrackingUsageDescription.trim()) {
    records.push(metadata('device-identifier', 'NSUserTrackingUsageDescription', evidence('NSUserTrackingUsageDescription')));
  }
  const ats = values.NSAppTransportSecurity;
  if (isObject(ats)) {
    for (const key of ['NSAllowsArbitraryLoads', 'NSAllowsArbitraryLoadsInWebContent', 'NSAllowsArbitraryLoadsForMedia']) {
      if (ats[key] === true) records.push(metadata('network-capability', key, evidence(key)));
    }
    if (isObject(ats.NSExceptionDomains) && Object.keys(ats.NSExceptionDomains).length) {
      records.push(metadata('network-capability', 'NSExceptionDomains', evidence('NSExceptionDomains', { entries: Object.keys(ats.NSExceptionDomains).length })));
    }
  }
  return { examined: Object.keys(values).length, records };
}

function pool(bytes, start, header, end) {
  requireFormat(header >= 28);
  const total = bytes.readUInt32LE(start + 8);
  const styles = bytes.readUInt32LE(start + 12);
  const utf8 = Boolean(bytes.readUInt32LE(start + 16) & 0x100);
  const base = start + bytes.readUInt32LE(start + 20);
  const styleStart = bytes.readUInt32LE(start + 24);
  const dataEnd = styleStart ? start + styleStart : end;
  requireFormat(total + styles <= maxRecords && start + header + (total + styles) * 4 <= base && base <= dataEnd && dataEnd <= end);
  const cache = new Map();
  return index => {
    if (index === 0xffffffff) return undefined;
    requireFormat(index < total);
    if (cache.has(index)) return cache.get(index);
    let offset = base + bytes.readUInt32LE(start + header + 4 * index);
    const lengthValue = (width, bit) => {
      const read = () => {
        requireFormat(offset + width <= dataEnd);
        const value = width === 1 ? bytes[offset] : bytes.readUInt16LE(offset);
        offset += width;
        return value;
      };
      const high = read();
      return high & bit ? (high & (bit - 1)) * bit * 2 + read() : high;
    };
    const count = lengthValue(utf8 ? 1 : 2, utf8 ? 0x80 : 0x8000);
    const length = utf8 ? lengthValue(1, 0x80) : count * 2;
    requireFormat(length <= 65536 && offset + length + (utf8 ? 1 : 2) <= dataEnd && bytes[offset + length] === 0 &&
      (utf8 || bytes[offset + length + 1] === 0));
    const text = new TextDecoder(utf8 ? 'utf-8' : 'utf-16le', { fatal: true }).decode(bytes.subarray(offset, offset + length));
    cache.set(index, text);
    return text;
  };
}

function androidBinary(bytes) {
  requireFormat(bytes.length >= 8 && bytes.readUInt16LE() === 3);
  let at = bytes.readUInt16LE(2);
  const end = bytes.readUInt32LE(4);
  requireFormat(at >= 8 && at <= end && end === bytes.length);
  let string;
  const records = [];
  const ancestry = [];
  let chunks = 0;
  while (at < end) {
    requireFormat(++chunks <= maxRecords && at + 8 <= end);
    const type = bytes.readUInt16LE(at);
    const header = bytes.readUInt16LE(at + 2);
    const size = bytes.readUInt32LE(at + 4);
    requireFormat(header >= 8 && size >= header && at + size <= end);
    if (type === 1) {
      requireFormat(!string);
      string = pool(bytes, at, header, at + size);
    } else if (type === 0x102) {
      requireFormat(string && header >= 16 && size >= header + 20);
      const ext = at + header;
      const name = string(bytes.readUInt32LE(ext + 4));
      const start = bytes.readUInt16LE(ext + 8);
      const width = bytes.readUInt16LE(ext + 10);
      const count = bytes.readUInt16LE(ext + 12);
      requireFormat(name && start >= 20 && width >= 20 && count <= 1024 && header + start + count * width <= size);
      requireFormat((!records.length || ancestry.length > 0) && ancestry.length < 256);
      ancestry.push(name);
      const attrs = Object.create(null);
      for (let i = 0; i < count; i++) {
        const item = ext + start + i * width;
        const ns = string(bytes.readUInt32LE(item));
        const key = string(bytes.readUInt32LE(item + 4));
        if (ns !== androidNamespace || !key) continue;
        const raw = string(bytes.readUInt32LE(item + 8));
        const dataType = bytes[item + 15];
        const data = bytes.readUInt32LE(item + 16);
        attrs[key] = raw ?? (dataType === 3 ? string(data) : dataType === 0x12 ? Boolean(data) : undefined);
      }
      records.push({ name, attrs, line: bytes.readUInt32LE(at + 8) });
    } else if (type === 0x103) {
      requireFormat(string && header >= 16 && size >= header + 8 && ancestry.length > 0 &&
        string(bytes.readUInt32LE(at + header + 4)) === ancestry.pop());
    }
    at += size;
  }
  requireFormat(records[0]?.name === 'manifest' && !ancestry.length, 'Missing or unclosed Android manifest root');
  return records;
}

function androidXml(text) {
  const tags = [];
  const source = text.replace(/<!--[\s\S]*?-->/g, match => match.replace(/[^\r\n]/g, ' '));
  let last = 0;
  let line = 1;
  const prefixes = new Set();
  for (const match of source.matchAll(/<([A-Za-z][\w.-]*)([\t\r\n /](?:[^"'<>]|"[^"]*"|'[^']*')*)?>/g)) {
    requireFormat(tags.length < maxRecords, 'Manifest element limit exceeded');
    line += (source.slice(last, match.index).match(/\n/g) ?? []).length;
    last = match.index;
    const attrs = Object.create(null);
    const attributePairs = [...(match[2] ?? '').matchAll(/\b([\w.-]+):([\w.-]+)\s*=\s*(["'])([\s\S]*?)\3/g)];
    if (!tags.length) {
      for (const [, prefix, alias, , value] of attributePairs) if (prefix === 'xmlns' && xmlText(value) === androidNamespace) prefixes.add(alias);
    }
    for (const [, prefix, key, , value] of attributePairs) if (prefixes.has(prefix)) attrs[key] = xmlText(value);
    tags.push({ name: match[1], attrs, line });
  }
  requireFormat(tags[0]?.name === 'manifest', 'Missing Android manifest root');
  return tags;
}

function androidAudit(tags, binary) {
  const records = [];
  for (const { name, attrs, line } of tags) {
    const evidence = (field, value) => ({ kind: 'manifest', platform: 'android', encoding: binary ? 'binary-xml' : 'xml', field, value });
    if (/^uses-permission(?:-sdk-(?:23|m))?$/.test(name) && /^(?:(?:android\.permission\.(?:INTERNET|ACCESS_NETWORK_STATE|AD_ID))|com\.google\.android\.gms\.permission\.AD_ID)$/.test(attrs.name ?? '')) {
      records.push(metadata('network-capability', `${name}:${attrs.name}`, evidence('permission', attrs.name), line));
    }
    if (name === 'application' && (attrs.usesCleartextTraffic === true || attrs.usesCleartextTraffic === 'true')) {
      records.push(metadata('network-capability', 'usesCleartextTraffic', evidence('usesCleartextTraffic', true), line));
    }
    if (['provider', 'service', 'receiver'].includes(name) && typeof attrs.name === 'string' &&
        /^(?:com\.google\.firebase\.provider\.FirebaseInitProvider|io\.sentry\.android\.core\.SentryInitProvider|com\.google\.android\.gms\.measurement\.[\w.$]+)$/.test(attrs.name) &&
        attrs.enabled !== false && attrs.enabled !== 'false') {
      records.push(metadata('manifest-initializer', `${name}:${attrs.name}`, evidence(name, attrs.name), line));
    }
    if (name === 'meta-data' && typeof attrs.name === 'string' &&
        /^(?:firebase_(?:analytics|crashlytics)_collection_enabled|google_analytics_automatic_screen_reporting_enabled|io\.sentry\.auto-init)$/.test(attrs.name) &&
        (attrs.value === true || attrs.value === 'true')) {
      records.push(metadata('telemetry-config', `${attrs.name}:true`, evidence('meta-data', attrs.name), line));
    }
  }
  return { examined: tags.length, records };
}

function msixAudit(content) {
  const text = content.replace(/<!--[\s\S]*?-->/g, match => match.replace(/[^\r\n]/g, ' '));
  const records = [];
  const trust = new Set();
  let trustLine;
  let examined = 0;
  let last = 0;
  let line = 1;
  for (const match of text.matchAll(/<(?:[A-Za-z][\w.-]*:)?([A-Za-z][\w.-]*)([\t\r\n /](?:[^"'<>]|"[^"]*"|'[^']*')*)?>/g)) {
    requireFormat(++examined <= maxRecords && (examined > 1 || match[1] === 'Package'), 'Missing or oversized Appx package manifest');
    line += (text.slice(last, match.index).match(/\n/g) ?? []).length;
    last = match.index;
    const attrs = Object.create(null);
    for (const [, name, , value] of (match[2] ?? '').matchAll(/(?:^|\s)(?:[\w.-]+:)?([\w.-]+)\s*=\s*(["'])([\s\S]*?)\2/g)) attrs[name] = xmlText(value);
    if (match[1] === 'Capability' && /^(?:internetClient(?:Server)?|privateNetworkClientServer)$/.test(attrs.Name ?? '')) {
      records.push(metadata('network-capability', attrs.Name, { kind: 'manifest', platform: 'windows', encoding: 'appx-xml', field: 'Capability', value: attrs.Name }, line));
    }
    if (match[1] === 'Capability' && attrs.Name === 'runFullTrust') { trust.add('runFullTrust'); trustLine ??= line; }
    if (match[1] === 'Application' && /^windows\.fullTrustApplication$/i.test(attrs.EntryPoint ?? '')) { trust.add('fullTrustApplication'); trustLine ??= line; }
    if (match[1] === 'Application' && /^mediumIL$/i.test(attrs.TrustLevel ?? '')) { trust.add('mediumIL'); trustLine ??= line; }
  }
  requireFormat(examined > 0, 'Missing Appx package manifest');
  if (trust.size) records.push(metadata('desktop-full-trust', 'full-trust', { kind: 'manifest', platform: 'windows', encoding: 'appx-xml',
    field: 'Execution trust', value: [...trust].sort().join(', ') }, trustLine));
  return { examined, records };
}

function decode(bytes) {
  const kind = bytes[0] === 0xff && bytes[1] === 0xfe ? 'utf-16le' : bytes[0] === 0xfe && bytes[1] === 0xff ? 'utf-16be' : 'utf-8';
  return new TextDecoder(kind, { fatal: true }).decode(bytes);
}

export function auditStructured(kind, bytes) {
  if (kind === 'apple') {
    const binary = bytes.subarray(0, 6).toString('ascii') === 'bplist';
    return appleAudit(binary ? binaryPlist(bytes) : plistXml(decode(bytes)), binary);
  }
  if (kind === 'android') {
    const binary = bytes.length >= 2 && bytes.readUInt16LE() === 3;
    return androidAudit(binary ? androidBinary(bytes) : androidXml(decode(bytes)), binary);
  }
  if (kind === 'msix') return msixAudit(decode(bytes));
  return dependencyAudit(kind, decode(bytes));
}
