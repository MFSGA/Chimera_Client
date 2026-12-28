import { isFlowId } from '../../lib/flowId.ts';
import type { Versions } from './diagnose.ts';
import { copyScope, sameScope, uniqueNames, validCatalog, validSelection, type Catalog, type Scope, type Service } from './probeScope.ts';

interface Context extends Versions { instanceId: string }
export interface ProbeOptions extends Context, Catalog {
  schemaVersion: 1;
  targets: string[];
  proxies: string[];
  truncated: boolean;
}
export interface ProbeRequest extends Context, Scope {
  requestId: string;
  target: string;
  serviceId?: string;
  proxies: string[];
}

const dnsStates = ['resolved', 'noAddress', 'blocked', 'failed', 'timedOut'] as const;
const pathStates = ['verified', 'refused', 'unreachable', 'dialFailed', 'tlsFailed', 'timedOut'] as const;
type DnsStatus = typeof dnsStates[number];
type PathStatus = typeof pathStates[number];
export interface Step<T extends string = string> {
  status: T;
  elapsedMs: number;
  phase?: 'dns' | 'dial' | 'tls' | 'http' | 'policy';
  reason?: 'directDisabled' | 'noPublicAddress' | 'chainOnly';
  dialMs?: number;
  tlsMs?: number;
  http?: { status: 'matched' | 'unexpected' | 'failed' | 'timedOut'; statusCode?: number; elapsedMs: number };
}
export type Path = Step<PathStatus | 'skipped'>;
export interface ChainResult {
  diagnosis: 'reached' | 'inconclusive' | 'failed' | 'down' | 'skipped';
  path: Path;
}

export interface Comparison extends Context, Scope {
  schemaVersion: 1;
  requestId: string;
  target: string;
  serviceId?: string;
  startedAtMs: number;
  elapsedMs: number;
  dns: Step<DnsStatus>;
  direct: Path;
  proxies: Path[];
  chainResults?: ChainResult[];
}

export const statusLabels = {
  resolved: 'Resolved', noAddress: 'No address', blocked: 'Address blocked', failed: 'Lookup failed',
  timedOut: 'Timed out', verified: 'TLS verified', skipped: 'Skipped', refused: 'Refused',
  unreachable: 'Unreachable', dialFailed: 'Dial failed', tlsFailed: 'TLS failed',
};

const allowedTargets = new Set(['www.gstatic.com', 'www.cloudflare.com']);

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
    && uniqueNames(o.proxies, 128) && typeof o.truncated === 'boolean' && validCatalog(o, o.proxies);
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
export function comparisonRequest(options: ProbeOptions, target: string, proxies: string[], serviceId?: string): ProbeRequest {
  const service = options.services?.find(s => s.id === serviceId);
  const permitted = serviceId === undefined ? allowedTargets.has(target) && options.targets.includes(target) : service?.host === target;
  if (!permitted || !validCatalog(options, options.proxies) || !validSelection(options, proxies, service)
    || !proxies.every(name => options.proxies.includes(name))) throw new Error('Invalid selection');
  const { instanceId, configVersion, policyVersion, networkVersion } = options;
  return { instanceId, configVersion, policyVersion, networkVersion, requestId: requestId(), target, proxies: [...proxies],
    ...copyScope(options), ...(service && { serviceId: service.id }) };
}

function milliseconds(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0 && value <= 8640000000000000;
}

function validStep(s: Step | undefined, elapsed: number, states: readonly string[]) {
  return !!s && states.includes(s.status) && milliseconds(s.elapsedMs) && s.elapsedMs <= elapsed
    && (s.phase === undefined || ['dns','dial','tls','http','policy'].includes(s.phase))
    && (s.reason === undefined || ['directDisabled','noPublicAddress','chainOnly'].includes(s.reason))
    && [s.dialMs, s.tlsMs].every(ms => ms === undefined || (milliseconds(ms) && ms <= s.elapsedMs));
}

function validPath(s: Path, elapsed: number, service?: Service, skip?: Step['reason']) {
  if (!validStep(s, elapsed, skip ? ['skipped'] : pathStates)) return false;
  if (skip && s.reason !== skip && !(s.reason === undefined && !service && skip === 'noPublicAddress')) return false;
  if (!skip && s.reason !== undefined) return false;
  if (s.phase && (s.phase === 'dns' || (s.phase === 'policy') !== !!skip)) return false;
  if (!service || s.status !== 'verified') return s.http === undefined && s.phase !== 'http';
  const http = s.http;
  if (s.phase !== 'http' || !http || !milliseconds(http.elapsedMs) || http.elapsedMs > s.elapsedMs) return false;
  if (http.status === 'timedOut' || http.status === 'failed') return http.statusCode === undefined;
  const code = http.statusCode;
  if (!Number.isInteger(code) || code! < 200 || code! > 599) return false;
  const matches = service.expectedStatus.split(/[,/]/).some(piece => {
    const [lo, hi = lo] = piece.split('-').map(Number);
    return code! >= lo && code! <= hi;
  });
  return http.status === (matches ? 'matched' : 'unexpected');
}

export function isComparison(value: unknown, sent: ProbeRequest, service?: Service): value is Comparison {
  if (!value || typeof value !== 'object') return false;
  const result = value as Partial<Comparison>;
  if (!sameContext(result, sent) || !isFlowId(result.requestId) || result.requestId !== sent.requestId
    || !sameScope(result, sent) || result.serviceId !== sent.serviceId || sent.serviceId !== service?.id
    || (service && service.host !== sent.target) || result.target !== sent.target
    || !milliseconds(result.startedAtMs) || !milliseconds(result.elapsedMs)) return false;
  const { dns, elapsedMs, direct, proxies, chainResults } = result;
  if (!dns || !validStep(dns, elapsedMs, dnsStates) || dns.http !== undefined || dns.reason !== undefined
    || (dns.phase !== undefined && dns.phase !== 'dns') || !direct || !Array.isArray(proxies)
    || proxies.length !== sent.proxies.length) return false;
  const blocked = dns.status !== 'resolved' ? 'noPublicAddress' : undefined;
  const skip = service ? blocked : undefined;
  if (!validPath(direct, elapsedMs, service, sent.chain ? 'chainOnly' : service && !service.allowDirect ? 'directDisabled' : blocked)
    || !proxies.every(p => validPath(p, elapsedMs, service, skip))) return false;
  if (!sent.chain) return chainResults === undefined;
  if (!Array.isArray(chainResults) || chainResults.length !== proxies.length
    || !chainResults.every(pair => !!pair && validPath(pair.path, elapsedMs, service, skip))) return false;
  const reached = chainResults.some(pair => pair.path.status === 'verified');
  return chainResults.every(({ path, diagnosis }, i) => diagnosis === (skip ? 'skipped'
    : path.status === 'verified' ? 'reached' : proxies[i].status !== 'verified' ? 'down'
      : reached ? 'failed' : 'inconclusive'));
}

// Successful HTTP checks are stronger evidence than a TLS handshake. Even an
// explicitly expected denial or server error cannot qualify a standby node.
export function passed(step?: Path) {
  return step?.status === 'verified' && (!step.http
    || (step.http.status === 'matched' && (step.http.statusCode ?? 600) < 400));
}

export function copyStep<T extends string>(step: Step<T>): Step<T> {
  const { status, elapsedMs, phase, dialMs, tlsMs, reason, http } = step;
  const clean: Step<T> = { status, elapsedMs };
  if (phase) clean.phase = phase;
  if (reason) clean.reason = reason;
  if (dialMs !== undefined) clean.dialMs = dialMs;
  if (tlsMs !== undefined) clean.tlsMs = tlsMs;
  if (http) {
    clean.http = { status: http.status, elapsedMs: http.elapsedMs };
    if (http.statusCode !== undefined) clean.http.statusCode = http.statusCode;
  }
  return clean;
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
