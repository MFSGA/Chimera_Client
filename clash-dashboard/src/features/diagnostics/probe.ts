import { isFlowId } from '../../lib/flowId.ts';
import type { Versions } from './diagnose.ts';

interface Context extends Versions { instanceId: string }
export interface ProbeOptions extends Context {
  schemaVersion: 1;
  targets: string[];
  proxies: string[];
  truncated: boolean;
}
export interface ProbeRequest extends Context {
  requestId: string;
  target: string;
  proxies: string[];
}

const dnsStates = ['resolved', 'noAddress', 'blocked', 'failed', 'timedOut'] as const;
const pathStates = ['verified', 'refused', 'unreachable', 'dialFailed', 'tlsFailed', 'timedOut'] as const;
type DnsStatus = typeof dnsStates[number];
type PathStatus = typeof pathStates[number];
interface Step<T extends string> { status: T; elapsedMs: number }

export interface Comparison extends Context {
  schemaVersion: 1;
  requestId: string;
  target: string;
  startedAtMs: number;
  elapsedMs: number;
  dns: Step<DnsStatus>;
  direct: Step<PathStatus | 'skipped'>;
  proxies: Step<PathStatus>[];
}

export const statusLabels = {
  resolved: 'Resolved', noAddress: 'No address', blocked: 'Address blocked', failed: 'Lookup failed',
  timedOut: 'Timed out', verified: 'TLS verified', skipped: 'Skipped', refused: 'Refused',
  unreachable: 'Unreachable', dialFailed: 'Dial failed', tlsFailed: 'TLS failed',
};

const allowedTargets = new Set(['www.gstatic.com', 'www.cloudflare.com']);
const encoder = new TextEncoder();

function uniqueNames(values: unknown, max: number): values is string[] {
  return Array.isArray(values) && values.length <= max && new Set(values).size === values.length
    && values.every(v => typeof v === 'string' && v.length <= 256 && v.trim() && !/\p{Cc}/u.test(v)
      && encoder.encode(v).length <= 256);
}

function sameContext(value: Partial<Context> & { schemaVersion?: number }, current: Context) {
  return value.schemaVersion === 1 && isFlowId(value.instanceId) && value.instanceId === current.instanceId
    && value.configVersion === current.configVersion && value.policyVersion === current.policyVersion
    && value.networkVersion === current.networkVersion;
}

export function isProbeOptions(value: unknown, snapshot: Context): value is ProbeOptions {
  if (!value || typeof value !== 'object') return false;
  const o = value as Partial<ProbeOptions>;
  return sameContext(o, snapshot) && uniqueNames(o.targets, allowedTargets.size)
    && o.targets.length > 0 && o.targets.every(t => allowedTargets.has(t))
    && uniqueNames(o.proxies, 128) && typeof o.truncated === 'boolean';
}

// LAN dashboards over HTTP may have getRandomValues but no randomUUID.
function requestId() {
  if (crypto.randomUUID) return crypto.randomUUID();
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  bytes[6] = (bytes[6] & 15) | 64;
  bytes[8] = (bytes[8] & 63) | 128;
  const hex = Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');
  return [hex.slice(0, 8), hex.slice(8, 12), hex.slice(12, 16), hex.slice(16, 20), hex.slice(20)].join('-');
}

// Only the approved selection and its original controller revision may leave this page.
export function comparisonRequest(options: ProbeOptions, target: string, proxies: string[]): ProbeRequest {
  if (!allowedTargets.has(target) || !options.targets.includes(target) || !uniqueNames(proxies, 3)
    || !proxies.every(name => options.proxies.includes(name))) throw new Error('Invalid selection');
  const { instanceId, configVersion, policyVersion, networkVersion } = options;
  return { instanceId, configVersion, policyVersion, networkVersion, requestId: requestId(), target, proxies: [...proxies] };
}

function milliseconds(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0 && value <= 8640000000000000;
}

export function isComparison(value: unknown, sent: ProbeRequest): value is Comparison {
  if (!value || typeof value !== 'object') return false;
  const result = value as Partial<Comparison>;
  if (!sameContext(result, sent) || !isFlowId(result.requestId) || result.requestId !== sent.requestId
    || result.target !== sent.target || !milliseconds(result.startedAtMs) || !milliseconds(result.elapsedMs)) return false;
  const { dns, elapsedMs } = result;
  const step = (s: Step<string> | undefined, states: readonly string[]) =>
    s && states.includes(s.status) && milliseconds(s.elapsedMs) && s.elapsedMs <= elapsedMs;
  return !!dns && !!step(dns, dnsStates) && !!step(result.direct, dns.status === 'resolved' ? pathStates : ['skipped'])
    && Array.isArray(result.proxies) && result.proxies.length === sent.proxies.length
    && result.proxies.every(p => step(p, pathStates));
}

export function nextCheck(result: Comparison) {
  const anyProxy = result.proxies.some(p => p.status === 'verified');
  if (result.dns.status !== 'resolved') {
    if (result.dns.status === 'blocked') return 'DIRECT was skipped. Check local DNS overrides and address policy.';
    return anyProxy
      ? 'A proxy verified TLS while local resolution failed. Check the local resolver and its cache.'
      : 'DIRECT was skipped. Check local DNS before comparing paths.';
  }
  if (result.direct.status !== 'verified') {
    if (anyProxy) return 'A proxy verified TLS. Check the direct route and local DNS answer for this host.';
    return result.proxies.length
      ? 'No path verified TLS. Compare another target before attributing this to a proxy.'
      : 'Check the direct route or select a proxy for comparison.';
  }
  if (result.proxies.some(p => p.status !== 'verified')) {
    return 'DIRECT verified TLS. Check the failed proxy paths and their DNS handling for this host.';
  }
  return 'The tested paths verified TLS. Check the affected application separately.';
}
