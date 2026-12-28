import { isFlowId } from '../../lib/flowId.ts';
import { attemptAdvice, matchesAttempt, type AttemptCause } from './fault.ts';
import type { FlowDetail, Versions } from './diagnose.ts';

interface Attempt { flowId: string; outcome: string; recordedAtMs: number; cause?: AttemptCause; current?: boolean }
interface Closure { flowId: string; endReason: string; closedAtMs: number; current?: boolean | null }

interface RoutingSummary {
  ruleCount: number;
  indexedDomainRules: number;
  inlineRules: number;
  unreachableRules: number;
}

export interface Overview extends Versions {
  schemaVersion: 1;
  instanceId: string;
  capturedAtMs: number;
  phase: string;
  dnsStatus: string;
  tunStatus: string;
  routing?: RoutingSummary;
  attempts: Attempt[];
  closures: Closure[];
}

function validTime(value: unknown) {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0 && value <= 8640000000000000;
}

function validRouting(value: unknown): value is RoutingSummary {
  if (!value || typeof value !== 'object') return false;
  const { ruleCount, indexedDomainRules, inlineRules, unreachableRules } = value as RoutingSummary;
  return [ruleCount, indexedDomainRules, inlineRules, unreachableRules].every(n => Number.isSafeInteger(n) && n >= 0)
    && indexedDomainRules + inlineRules + unreachableRules <= ruleCount;
}

// Optional on older controllers. Never request /rules to fill in missing data.
export function routingNote(snapshot: Overview) {
  if (!validRouting(snapshot.routing)) return;
  const { ruleCount, indexedDomainRules, unreachableRules } = snapshot.routing;
  const counts = 'Routing rules · ' + ruleCount + ' total · ' + indexedDomainRules + ' indexed by domain';
  if (!unreachableRules) return counts;
  const tail = unreachableRules === 1 ? '1 rule follows' : unreachableRules + ' rules follow';
  return counts + '. ' + tail + ' the first MATCH and cannot run.';
}

export function isOverview(value: unknown): value is Overview {
  if (!value || typeof value !== 'object') return false;
  const o = value as Partial<Overview>;
  return o.schemaVersion === 1 && isFlowId(o.instanceId) && validTime(o.capturedAtMs)
    && [o.configVersion, o.policyVersion, o.networkVersion].every(v => typeof v === 'number' && Number.isSafeInteger(v) && v >= 0)
    && [o.phase, o.dnsStatus, o.tunStatus].every(v => typeof v === 'string' && v.length > 0)
    && (o.routing === undefined || validRouting(o.routing))
    && Array.isArray(o.attempts) && o.attempts.length <= 16
    && o.attempts.every(e => isFlowId(e?.flowId) && typeof e.outcome === 'string' && validTime(e.recordedAtMs)
      && ((e.cause === undefined && e.current === undefined) || matchesAttempt(e.outcome,e.cause,e.current)))
    && Array.isArray(o.closures) && o.closures.length <= 16
    && o.closures.every(e => isFlowId(e?.flowId) && typeof e.endReason === 'string' && validTime(e.closedAtMs)
      && (e.current == null || typeof e.current === 'boolean'));
}

const attempts = new Map([
  ['dialFailed', 'Dial failed'], ['pathPlanningFailed', 'Path planning failed'],
  ['staleNetworkDiscarded', 'Network changed during setup'], ['staleDecisionDiscarded', 'Decision superseded'],
]);
const closures = new Map([
  ['completed', 'Completed'], ['inboundClosed', 'Inbound closed'], ['outboundClosed', 'Outbound closed'],
  ['idleTimeout', 'Idle timeout'], ['networkChanged', 'Network changed'], ['outboundChanged', 'Outbound changed'],
  ['ioError', 'I/O error'], ['controllerRequested', 'Closed by controller'],
]);

export function timeline(snapshot: Overview) {
  return [
    ...snapshot.attempts.map(e => ({
      flowId: e.flowId, at: e.recordedAtMs, kind: 'Attempt',
      label: (e.current === false ? 'Earlier · ' : '') + (attemptAdvice(e.cause)?.title ?? attempts.get(e.outcome) ?? 'Unknown outcome'),
    })),
    ...snapshot.closures.map(e => ({
      flowId: e.flowId, at: e.closedAtMs, kind: 'Closure',
      label: (e.current === false ? 'Earlier · ' : e.current === null ? 'Version unknown · ' : '')
        + (closures.get(e.endReason) ?? 'Flow closed'),
    })),
  ].sort((a, b) => b.at - a.at);
}

const dns = new Map([
  ['healthy', 'Healthy'], ['degraded', 'Degraded'], ['unavailable', 'Unavailable'],
  ['disabled', 'Monitoring off'], ['unknown', 'No recent evidence'],
]);
const tun = new Map([['ready', 'Ready'], ['inactive', 'Inactive'], ['unsupported', 'Not compiled']]);
const network = new Map([
  ['observing', 'Observing'], ['unsupported', 'Unsupported'], ['recovering', 'Recovering'],
  ['awaitingTraffic', 'Awaiting traffic'], ['trafficVerified', 'Traffic verified'],
  ['waitingForNetwork', 'Waiting for network'], ['degraded', 'Degraded'],
]);

export function labels(snapshot: Overview) {
  return {
    network: network.get(snapshot.phase) ?? 'Unknown',
    dns: dns.get(snapshot.dnsStatus) ?? 'Unknown',
    tun: tun.get(snapshot.tunStatus) ?? 'Unknown',
  };
}

type Runtime = Versions & { instanceId: string };

// A later observation cannot explain an earlier flow by itself.
export function sameRuntime(snapshot: Runtime, value: Runtime) {
  return snapshot.instanceId === value.instanceId && snapshot.configVersion === value.configVersion
    && snapshot.policyVersion === value.policyVersion && snapshot.networkVersion === value.networkVersion;
}

export function contextNote(snapshot: Overview, detail: FlowDetail) {
  if (!sameRuntime(snapshot, detail)) {
    return 'The runtime changed between reads. Refresh before comparing these records.';
  }
  const current = labels(snapshot);
  return 'The snapshot shows network status “' + current.network + '”, passive DNS “' + current.dns
    + '” and TUN task “' + current.tun + '”. These observations alone cannot explain this event.';
}
