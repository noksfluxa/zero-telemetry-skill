import { isIP } from 'node:net';

const sdkPatterns = [
  /(?:@sentry[/:][\w.-]+|\bsentry[-_.](?:sdk|android|unity)\b|\bSentry(?:\.init|::init|SDK\.start|\.capture\w*|\.start)\b)/i,
  /\b(?:FirebaseAnalytics|FirebaseCrashlytics|FIRAnalytics|FIRCrashlytics|Crashlytics|AppMeasurement|GoogleAnalytics|Firebase\.Analytics|MSACAnalytics|MSACCrashes|AppCenter\.(?:Analytics|Crashes))\b/i,
  /\b(?:firebase[-_./:](?:analytics|crashlytics)|play-services-measurement[-\w]*|posthog[-_.](?:js|node|python|react-native)|mixpanel[-_.](?:browser|node|react-native|swift)|opentelemetry-(?:exporter|sdk)[\w-]*|OpenTelemetry\.Exporter\.[\w.]+|ApplicationInsights|rollbar|bugsnag|datadog[-_.](?:rum|sdk)|com\.datadoghq:[\w.-]+)\b/i,
  /@(?:amplitude|segment|fullstory|logrocket)\/[\w.-]+|@fingerprintjs\/fingerprintjs(?:-pro)?|@microsoft\/applicationinsights[\w-]*/i,
];

export const rules = [
  { id: 'declared-sdk', severity: 'high', message: 'Known telemetry SDK appears in structured dependency metadata. Review shipped activation and configuration.' },
  { id: 'privacy-declaration', severity: 'review', message: 'Release privacy metadata declares tracking, collection, or protected API use.' },
  { id: 'manifest-initializer', severity: 'review', message: 'A release manifest registers a known telemetry or multipurpose SDK initializer.' },
  { id: 'telemetry-sdk', severity: 'high', message: 'Analytics, crash reporting, tracing, or fingerprinting SDK reference.', patterns: sdkPatterns },
  { id: 'possible-telemetry-symbol', severity: 'review', message: 'A generic telemetry type or interface name. Check the implementation and whether it uses a network sink.', pattern: /\b(?:TelemetryClient|ITelemetryClient|TelemetryExporter|IAnalyticsClient)\b/ },
  { id: 'telemetry-call', severity: 'high', message: 'Possible telemetry initialization or event submission.',
    pattern: /\b(?:gtag|ga|fbq|rudderanalytics\.(?:track|identify)|(?:analytics|posthog|mixpanel|amplitude|appInsights|telemetry)\.(?:identify|track|trackEvent|capture|init|logEvent)|(?:logEvent|setUserId|setAnalyticsCollectionEnabled|setCrashlyticsCollectionEnabled))\s*\(/i },
  { id: 'telemetry-config', severity: 'high', message: 'Telemetry configuration key. Check configuration values, build variants, and auto-initialization.',
    pattern: /\b(?:SENTRY_DSN|POSTHOG_API_KEY|MIXPANEL_TOKEN|GOOGLE_MEASUREMENT_ID|NEXT_PUBLIC_GA_ID|AMPLITUDE_API_KEY|APPLICATIONINSIGHTS_CONNECTION_STRING|OTEL_EXPORTER_OTLP(?:_ENDPOINT|_HEADERS)?|firebase_(?:analytics|crashlytics)_collection_enabled|FIREBASE_ANALYTICS_COLLECTION_(?:ENABLED|DEACTIVATED)|FirebaseCrashlyticsCollectionEnabled|google_analytics_(?:automatic_screen_reporting_enabled|adid_collection_enabled|default_allow_analytics_storage))\b/i },
  { id: 'device-identifier', severity: 'review', message: 'Device identifier or fingerprinting API. Trace storage, hashing, and outbound use.',
    pattern: /\b(?:ASIdentifierManager|ATTrackingManager|requestTrackingAuthorization|advertisingIdentifier|identifierForVendor|advertisingId|AdvertisingIdClient|ANDROID_ID|GetHardwareId|MachineGuid|IOPlatformSerialNumber|IOPlatformUUID|Build\.getSerial|telephonyManager\.get(?:DeviceId|Imei)|Win32_(?:BIOS|ComputerSystemProduct)|machine-id|FingerprintJS|NSUserTrackingUsageDescription)\b/i },
  { id: 'network-capability', severity: 'review', message: 'Network permission, entitlement, or privacy declaration.',
    pattern: /\b(?:android\.permission\.(?:INTERNET|ACCESS_NETWORK_STATE|AD_ID)|com\.google\.android\.gms\.permission\.AD_ID|com\.apple\.security\.network\.(?:client|server)|NSPrivacyTracking(?:Domains)?|NSAppTransportSecurity|NSAllowsArbitraryLoads)\b|<(?:(?:\w+):)?Capability\b[^>]*\bName\s*=\s*["'](?:internetClient(?:Server)?|privateNetworkClientServer)["']/i },
  { id: 'desktop-full-trust', severity: 'review', message: 'Full-trust desktop packaging. Review process and helper network behavior independently of capability declarations.',
    pattern: /<(?:(?:\w+):)?Capability\b[^>]*\bName\s*=\s*["']runFullTrust["']/i },
  { id: 'network-api', severity: 'review', message: 'Network API or remote-load surface. Resolve the destination and runtime trigger.',
    pattern: /\b(?:fetch|sendBeacon|EventSource)\s*\(|\b(?:XMLHttpRequest|WebSocket|WebTransport|RTCPeerConnection|axios(?:\.(?:get|post|put|create))?|URLSession\.(?:shared|configuration)|WKWebView|OkHttpClient|Retrofit\.Builder|HttpClient|HttpURLConnection|UnityWebRequest|NSURLSession|(?:requests|httpx)\.(?:get|post|request)|(?:http|https|net|tls|dgram)\.(?:get|request|connect|createSocket)|(?:TcpClient|UdpClient)|socket\.connect|curl_easy_perform|WinHttpSendRequest|reqwest::(?:get|Client)|http\.Get|http\.NewRequest)\b/i },
  { id: 'remote-update', severity: 'review', message: 'Update or remote configuration SDK. Check automatic checks and background behavior.',
    pattern: /\b(?:autoUpdater|electron-updater|Squirrel\.UpdateManager|Sparkle\.framework|SPUStandardUpdaterController|FirebaseRemoteConfig|firebase-config|@firebase\/remote-config|expo-updates|CodePush|SFSafariViewController|SKAdNetworkItems)\b/i },
  { id: 'media-helper', severity: 'review', message: 'Media helper reference. Trace input demuxing and subprocess arguments, including inherited network and nested URL protocols.',
    pattern: /\b(?:ResolveFfmpegPath|ResolveFfprobePath|FFmpegKit|ffmpeg[.-]static|ffprobe[.-]static|fluent-ffmpeg|ffmpeg-python|avformat_open_input)\b|\b(?:ffmpeg|ffprobe)(?:\.exe)?["']\s*[,)]/i },
  { id: 'network-import', severity: 'review', message: 'Networking module import. Inspect where it is used and whether the import is part of the shipping target.',
    pattern: /(?:\b(?:from|import|using)\s+(?:urllib\.request|socket|requests|httpx|System\.Net\.Http|System\.Net\.Sockets|Network|reqwest)\b|\b(?:from\s*|require\s*\(\s*|import\s*\(\s*)["'](?:node:)?(?:https?|http2|net|tls|dgram|undici|ws)["'])/ },
  { id: 'binary-network', severity: 'review', message: 'Compiled artifact contains a networking or remote media symbol. Trace linked or imported network capabilities and runtime behavior.' },
  { id: 'telemetry-endpoint', severity: 'high', message: 'Known telemetry destination or a metrics ingestion endpoint.' },
  { id: 'possible-telemetry-path', severity: 'review', message: 'An endpoint path resembles telemetry ingestion. Trace its request method, purpose, and payload.' },
  { id: 'network-destination-binding', severity: 'review', message: 'A request call references a literal destination binding in the same file. Verify scope and actual runtime use.' },
  { id: 'remote-asset', severity: 'review', message: 'Remote font, script, style, image, CDN, or web resource. Consider a licensed local asset.' },
  { id: 'external-url', severity: 'review', message: 'External URL in source or configuration. Determine whether the app loads it.' },
];

const trackingHosts = /(?:^|\.)(?:sentry\.io|ingest\.sentry\.io|google-analytics\.com|googletagmanager\.com|app-measurement\.com|doubleclick\.net|posthog\.com|mixpanel\.com|amplitude\.com|segment\.io|segment\.com|hotjar\.com|clarity\.ms|fullstory\.com|bugsnag\.com|rollbar\.com|browser-intake-datadoghq\.com|applicationinsights\.azure\.com|applicationinsights\.io|js\.monitor\.azure\.com|in\.appcenter\.ms|analytics\.google\.com)$/i;
const assetHosts = /(?:^|\.)(?:fonts\.googleapis\.com|fonts\.gstatic\.com|jsdelivr\.net|unpkg\.com|cdnjs\.cloudflare\.com|bootstrapcdn\.com|use\.typekit\.net|esm\.sh|skypack\.dev)$/i;
const telemetryPaths = /\/(?:collect|telemetry|beacon|analytics|metrics|v1\/(?:traces|metrics|logs))(?:\/|$)/i;
const ruleById = new Map(rules.map(rule => [rule.id, rule]));
const binaryRules = new Set(['telemetry-sdk', 'telemetry-config', 'telemetry-endpoint', 'device-identifier']);
const binaryNetwork = /(?:^|[^\w])(?:WinHttp(?:Open|Connect|SendRequest)|InternetOpen(?:Url)?[AW]?|WSAConnect|curl_easy_perform|curl_multi_perform|avformat_network_init|avformat_open_input|protocol_whitelist|CFNetwork|NSURLConnection)(?:$|[^\w])/i;

export function isLoopback(host) {
  if (typeof host !== 'string') return false;
  const folded = host.toLowerCase().replace(/\.$/, '').replace(/^\[([^\]]+)\]$/, '$1');
  if (folded === 'localhost' || folded.endsWith('.localhost')) return true;
  const family = isIP(folded);
  if (family === 4) return folded.startsWith('127.');
  if (family !== 6 || folded.includes('%')) return false;
  const canonical = new URL(`http://[${folded}]/`).hostname;
  return canonical === '[::1]' || /^\[::ffff:7f[0-9a-f]{2}:[0-9a-f]+\]$/.test(canonical);
}

export function isTelemetryUrl(url, inspectPath = true) {
  return trackingHosts.test(url.hostname.toLowerCase().replace(/\.$/, '')) || (inspectPath && telemetryPaths.test(url.pathname));
}

const networkReference = /(?:\b(?:https?|wss?):\/\/|(?:["'`]|\b(?:src|href)\s*=\s*|\burl\(\s*)\/\/)([^\s"'<>`\\),;]+)/gi;

function skipPassiveUrls(line, path) {
  const filename = path.split(/[\\/]/).at(-1);
  if (filename === '_headers' && /^\s*Content-Security-Policy(?:-Report-Only)?\s*:/i.test(line)) {
    const value = line.slice(line.indexOf(':') + 1);
    return value.split(';').filter(part => /^\s*report-uri\s/i.test(part)).join(';');
  }
  if (/\.html?$/i.test(path)) {
    line = line.replace(/<(?:link|meta)\b[^<>]*>/gi, tag => {
      const canonical = /^<link\b/i.test(tag) && /\srel\s*=\s*(?:["']canonical["']|canonical(?=\s|\/?>))/i.test(tag);
      const socialUrl = /^<meta\b/i.test(tag) && /\s(?:property|name)\s*=\s*["'](?:og:url|twitter:url)["']/i.test(tag);
      if (canonical) return tag.replace(/\shref\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+)/i, '');
      if (socialUrl) return tag.replace(/\scontent\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+)/i, '');
      return tag;
    });
  }
  if (/^sitemap(?:[-_.][\w.-]+)?\.xml$/i.test(filename ?? '')) line = line.replace(/<loc>[^<]*<\/loc>/gi, '');
  return line.replace(/["']@context["']\s*:\s*["']https?:\/\/schema\.org\/?["']/gi, '');
}

export function scanLine(line, context, path = '') {
  const matched = new Set();
  const binary = context === 'binary';
  const documentation = context === 'documentation';
  for (const rule of rules) {
    if (binary && !binaryRules.has(rule.id)) continue;
    if (documentation && rule.pattern) continue;
    if (rule.pattern?.test(line) || rule.patterns?.some(pattern => pattern.test(line))) matched.add(rule.id);
  }
  if (matched.has('telemetry-config') && /(?:^|["'{,;\s])(?:SENTRY_DSN|POSTHOG_API_KEY|MIXPANEL_TOKEN|FIREBASE_ANALYTICS_COLLECTION_ENABLED|firebase_crashlytics_collection_enabled|FirebaseCrashlyticsCollectionEnabled)["']?\s*[:=]\s*(?:false\b|null\b|undefined\b|""|'')\s*[,;}]*\s*$/i.test(line) &&
      !/["']https?:\/\//i.test(line)) matched.delete('telemetry-config');
  if (binary && binaryNetwork.test(line)) matched.add('binary-network');
  // Namespace declarations are identifiers. Strip only the declaration, preserving adjacent URLs.
  let normalized = line.replaceAll('\\/', '/');
  if (!binary) normalized = skipPassiveUrls(normalized, path);
  if (!binary && /\.(?:xml|xaml|axaml|svg|html?|manifest|plist|entitlements|nuspec|config|csproj|props|targets|xcprivacy)$/i.test(path)) {
    normalized = normalized.replace(/\b(?:xmlns(?::[\w.-]+)?|xsi:schemaLocation)\s*=\s*(["']).*?\1/gi, '');
  }
  if (!binary && /\.jsonc?$/i.test(path)) normalized = normalized.replace(/"\$schema"\s*:\s*"[^"\r\n]*"/g, '');
  if (documentation) normalized = normalized.replace(/(<a\b[^>]*?)\bhref\s*=\s*(["']).*?\2/gi, '$1');
  for (const match of normalized.matchAll(networkReference)) {
    let url;
    try { url = new URL(/^[a-z]+:/i.test(match[0]) ? match[0] : `https://${match[1]}`); } catch { continue; }
    const host = url.hostname.toLowerCase().replace(/\.$/, '');
    const ipv6 = host.startsWith('[') && host.endsWith(']') && isIP(host.slice(1, -1)) === 6;
    if (!ipv6 && !host.split('.').every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))) continue;
    if (isLoopback(host)) continue;
    const resourceLoad = /(?:@import|<script|<img|<iframe|rel=["'](?:stylesheet|preconnect|dns-prefetch)|url\()/i.test(normalized);
    if (documentation && !resourceLoad) continue;
    if (isTelemetryUrl(url, false)) matched.add('telemetry-endpoint');
    else if (context === 'dependency' || binary || /<!DOCTYPE/i.test(normalized)) continue;
    else if (telemetryPaths.test(url.pathname)) {
      if (/\bsendBeacon\s*\(|\bmethod\s*:\s*["']POST["']/i.test(line)) matched.add('telemetry-endpoint');
      else matched.add('possible-telemetry-path');
    }
    else if (assetHosts.test(host) || /\.(?:woff2?|ttf|otf|css|m?js|svg|png|jpe?g|gif|webp|avif|wasm)$/i.test(url.pathname) || resourceLoad) matched.add('remote-asset');
    else matched.add('external-url');
  }
  return [...matched].map(id => ruleById.get(id));
}
