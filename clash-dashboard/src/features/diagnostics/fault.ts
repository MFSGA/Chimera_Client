import type { FlowDetail, FlowLifecycle } from './diagnose.ts';

// Only the controller can identify a typed error. Keep wire labels and raw
// errors out of the copy used by the timeline, the AI preview and the report.
const planning = {
  fakeIpMappingMissing: ['Fake-IP mapping missing', 'Check whether the application still uses a cached Fake-IP address.'],
  interfaceUnavailable: ['Interface unavailable', 'Check the interface required by the matched rule.'],
  outboundMissing: ['Outbound missing', 'Check the outbound referenced by the matched rule.'],
  poolNotReady: ['Outbound pool unavailable', 'Check the network state and whether the outbound pool is ready.'],
  groupSelection: ['Group selection failed', 'Inspect eligible members and group health for this transport.'],
  pathPlanning: ['Path planning failed', 'Inspect the matched rule and its outbound.'],
};
const dialing = {
  dnsTimeout: ['DNS lookup timed out', 'Check recent resolver timeouts for this path.'],
  dnsFailure: ['DNS lookup failed', 'Check resolver health for the name used during setup.'],
  noAddress: ['DNS returned no usable address', 'Check the address family and resolver result for the name used during setup.'],
  localResources: ['Local resources exhausted', 'Check local socket and file descriptor limits.'],
  unsupported: ['Unsupported operation', 'Check the selected path’s transport and address family support.'],
  proxyPolicy: ['Proxy policy denied the request', 'Check the proxy’s access policy for this destination.'],
  proxyAuthentication: ['Proxy authentication failed', 'Check the configured credential source locally. Keep credentials out of reports.'],
  proxyServer: ['Proxy reported a general failure', 'Check other responses from this proxy at the same time.'],
  proxyEndpoint: ['Proxy endpoint setup failed', 'Check address resolution and reachability for the proxy endpoint.'],
  proxyReply: ['Proxy returned an error', 'Inspect the proxy response locally to identify the error.'],
  targetRefused: ['Proxy reported a refused connection', 'Check the destination port and whether its service is listening.'],
  targetUnreachable: ['Proxy reported an unreachable destination', 'Check the destination route from the proxy’s network.'],
  tlsCertificate: ['TLS certificate validation failed', 'Check the device clock and certificate chain for this connection.'],
  tlsHandshake: ['TLS handshake failed', 'Check which TLS endpoint failed during setup.'],
  directDial: ['Direct connection failed', 'Check reachability and the destination port on the direct path.'],
  rejected: ['Rejected by the selected outbound', 'Check which rule or group selected REJECT.'],
  dial: ['Dial failed', 'Check the recorded I/O category for this attempt.'],
};
const attempts = { ...planning, ...dialing };
export type AttemptCause = keyof typeof attempts | 'networkChanged' | 'decisionChanged';
type Cause = AttemptCause | 'outboundChanged' | 'transferError' | 'idleTimeout'
  | 'controllerClosed' | 'closed' | 'opened' | 'conflict' | 'unknown';
export interface Attribution {
  cause: Cause;
  certainty: 'observed' | 'limited' | 'conflict';
  current: boolean | null;
  related?: { attempts: number; sameCause: number; laterOpened: boolean };
}

export function attemptAdvice(cause?: Cause) {
  if (typeof cause !== 'string' || !Object.hasOwn(attempts,cause)) return;
  const [title,hint] = attempts[cause as keyof typeof attempts];
  return { title, hint };
}

const limited = new Set<Cause>(['pathPlanning','dial','directDial','proxyEndpoint','proxyReply','transferError','unknown']);
const discarded = (outcome: string) => outcome === 'staleNetworkDiscarded' || outcome === 'staleDecisionDiscarded';

export function matchesAttempt(outcome: string, cause: unknown, current: unknown) {
  if (typeof cause !== 'string' || typeof current !== 'boolean') return false;
  switch (outcome) {
    case 'dialFailed': return Object.hasOwn(dialing,cause);
    case 'pathPlanningFailed': return Object.hasOwn(planning,cause);
    case 'staleNetworkDiscarded': return !current && cause === 'networkChanged';
    case 'staleDecisionDiscarded': return !current && cause === 'decisionChanged';
    default: return false;
  }
}

function lifecycleCause(flow: FlowLifecycle | null): Cause {
  if (!flow || flow.state === 'active') return 'opened';
  switch (flow.endReason) {
    case 'ioError': return 'transferError';
    case 'controllerRequested': return 'controllerClosed';
    case 'idleTimeout': case 'networkChanged': case 'outboundChanged': return flow.endReason;
    case 'completed': case 'inboundClosed': case 'outboundClosed': return 'closed';
    default: return 'unknown';
  }
}

const planningCause = new Map<string, keyof typeof planning>([
  ['fakeIpMappingMissing', 'fakeIpMappingMissing'],
  ['ruleInterfaceResolutionFailed', 'interfaceUnavailable'],
  ['outboundNotFound', 'outboundMissing'],
  ['outboundPoolNotReady', 'poolNotReady'],
  ['outboundGroupSelectionFailed', 'groupSelection'],
]);

export function matchesAttribution(detail: FlowDetail) {
  const { attribution: a, decision: d, lifecycle: flow } = detail;
  if (!a || typeof a.cause !== 'string') return false;
  const current = d ? !discarded(d.outcome) && d.networkVersionAtStart === undefined && d.policyVersionAtStart === undefined
    && d.networkVersion === detail.networkVersion
    && d.policyVersion === detail.policyVersion && d.configVersion === detail.configVersion
    && (d.configVersionAtCompletion === undefined || d.configVersionAtCompletion === detail.configVersion) : null;
  if (a.current !== current || a.certainty !== (a.cause === 'conflict' ? 'conflict' : limited.has(a.cause) ? 'limited' : 'observed')) return false;
  const r = a.related;
  if (r !== undefined && (!r || !current || d?.outcome !== 'dialFailed' || flow || !Number.isSafeInteger(r.attempts)
    || !Number.isSafeInteger(r.sameCause) || r.sameCause < 1 || r.attempts > 256 || r.sameCause > r.attempts
    || typeof r.laterOpened !== 'boolean' || (r.laterOpened && r.attempts === r.sameCause))) return false;
  if (!d || d.outcome === 'connected') return a.cause === lifecycleCause(flow);
  if (flow && (d.outcome === 'dialFailed' || d.outcome === 'pathPlanningFailed')) return a.cause === 'conflict';
  if (d.outcome === 'pathPlanningFailed') {
    return !d.smart && a.cause === (planningCause.get(d.failureKind ?? '') ?? 'pathPlanning');
  }
  return matchesAttempt(d.outcome,a.cause,a.current);
}
