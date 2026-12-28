import { isFlowId } from '../../lib/flowId.ts';
import { uniqueNames, validDisplayName, validName } from './probeScope.ts';

const reasons = {
  lowest_score: 'Best penalty, then lowest adjusted delay',
  tolerance: 'Kept the previous choice within tolerance',
  no_healthy_candidate: 'No healthy member',
  no_candidates: 'No members available',
  udp_disabled: 'UDP is disabled for this group',
  no_udp_candidate: 'No healthy member supports UDP',
};
const candidateReasons = {
  ...reasons,
  unhealthy: 'Unhealthy', udp_unsupported: 'UDP unavailable', higher_penalty: 'Higher penalty',
  within_tolerance: 'Within tolerance', provider_order: 'Tied, later in provider order', delay: 'Higher delay',
};
export type Transport = 'tcp' | 'udp';
interface Recent {
  outcomes: number;
  failures: number;
  delaySamples: number;
  adjustedDialMs: number | null;
  penaltyRemainingMs: number | null;
}
interface Candidate {
  name: string;
  alive: boolean;
  eligible: boolean;
  nested: boolean;
  reason: keyof typeof candidateReasons;
  probeDelayMs: number | null;
  adjustedDelayMs: number | null;
  probePenalty: number;
  penalty: number;
  recent: Recent | null;
}
export interface SmartDecision {
  schemaVersion: 1;
  instanceId: string;
  network: Transport;
  group: string;
  selected: string | null;
  previous: string | null;
  reason: keyof typeof reasons;
  toleranceMs: number;
  total: number;
  truncated: boolean;
  candidates: Candidate[];
}
export interface SmartCatalog {
  schemaVersion: 1;
  instanceId: string;
  truncated: boolean;
  groups: string[];
}

export function isSmartCatalog(value: unknown, instance: string): value is SmartCatalog {
  const data = value as SmartCatalog;
  return data?.schemaVersion === 1 && isFlowId(instance) && data.instanceId === instance
    && typeof data.truncated === 'boolean' && uniqueNames(data.groups, 128)
    && !data.groups.some(n => n === '.' || n === '..');
}

const count = (n: unknown) => typeof n === 'number' && Number.isSafeInteger(n) && n >= 0;
const nullable = (n: unknown) => n === null || count(n);
function validCandidate(c: Candidate) {
  const r = c?.recent;
  return validDisplayName(c?.name) && typeof c.reason === 'string' && Object.hasOwn(candidateReasons, c.reason)
    && [c.alive, c.eligible, c.nested].every(v => typeof v === 'boolean')
    && (!c.eligible || c.alive) && count(c.penalty) && count(c.probePenalty)
    && nullable(c.probeDelayMs) && nullable(c.adjustedDelayMs)
    && (r === null || (count(r?.outcomes) && count(r.failures) && r.failures <= r.outcomes && count(r.delaySamples)
      && nullable(r.adjustedDialMs) && nullable(r.penaltyRemainingMs)));
}

export function isDecision(value: unknown, instance: string, group: string, network: Transport): value is SmartDecision {
  const d = value as SmartDecision;
  if (d?.schemaVersion !== 1 || d.instanceId !== instance || !isFlowId(instance) || d.group !== group
    || !validName(group) || d.network !== network || typeof d.reason !== 'string' || !Object.hasOwn(reasons, d.reason)
    || !count(d.toleranceMs) || !count(d.total) || (d.previous !== null && !validDisplayName(d.previous))
    || !Array.isArray(d.candidates) || d.candidates.length !== Math.min(d.total, 128)
    || d.truncated !== (d.total > 128) || !d.candidates.every(validCandidate)
    || new Set(d.candidates.map(c => c.name)).size !== d.candidates.length) return false;
  if (network === 'tcp' && (d.reason === 'udp_disabled' || d.reason === 'no_udp_candidate')) return false;
  const first = d.candidates[0];
  if (d.reason === 'lowest_score' || d.reason === 'tolerance') {
    return !!first?.eligible && first.name === d.selected && first.reason === d.reason
      && (d.reason !== 'tolerance' || d.previous === d.selected);
  }
  return d.selected === null && !d.candidates.some(c => c.eligible)
    && (d.reason !== 'no_candidates' || d.total === 0);
}

export function decisionText(data: SmartDecision) {
  if (data.reason === 'lowest_score' && data.candidates[0]?.adjustedDelayMs === null) {
    return 'First eligible member with the lowest penalty. No delay sample for this choice.';
  }
  return reasons[data.reason];
}
export const candidateText = (reason: Candidate['reason']) => candidateReasons[reason];
