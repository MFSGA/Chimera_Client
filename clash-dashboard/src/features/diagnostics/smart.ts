import { isPreferenceInterface, phaseLabel } from '../network/networkUtils.ts';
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
const persistenceLabels = {
  enabled: 'History cache on',
  disabled: 'History cache off',
  memoryOnly: 'Temporary history',
  unavailable: 'Cache unavailable · Using memory',
  retryPending: 'Save failed · Retry pending',
};
interface Learning {
  environment: 'temporary' | 'identified';
  primaryInterfaceKind: string;
  persistence: keyof typeof persistenceLabels;
}
interface Recent {
  restoredFrom?: 'cache' | 'networkReturn';
  restoredOutcomes?: number;
  restoredDelaySamples?: number;
  outcomes: number;
  failures: number;
  delaySamples: number;
  adjustedDialMs: number | null;
  penaltyRemainingMs: number | null;
}
interface Candidate {
  position?: number;
  name: string;
  alive: boolean;
  eligible: boolean;
  nested: boolean;
  reason: keyof typeof candidateReasons;
  probeDelayMs: number | null;
  adjustedDelayMs: number | null;
  probePenalty: number;
  penalty: number;
  penaltySource?: PenaltySource;
  recent: Recent | null;
}
export interface SmartDecision {
  learning?: Learning;
  scope?: Scope;
  explanation?: SmartChoice | null;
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

const count = (n: unknown): n is number => typeof n === 'number' && Number.isSafeInteger(n) && n >= 0;
const nullable = (n: unknown) => n === null || count(n);
function validLearning(l: Learning | undefined) {
  if (l === undefined) return true;
  if (l?.environment === 'temporary') return l.primaryInterfaceKind === 'unknown' && l.persistence === 'memoryOnly';
  return l?.environment === 'identified' && typeof l.primaryInterfaceKind === 'string'
    && (l.primaryInterfaceKind === 'unknown' || isPreferenceInterface(l.primaryInterfaceKind))
    && typeof l.persistence === 'string' && l.persistence !== 'memoryOnly' && Object.hasOwn(persistenceLabels, l.persistence);
}

function validRestoration(r: Recent, learning: Learning | undefined) {
  if (r.restoredFrom === undefined) return r.restoredOutcomes === undefined && r.restoredDelaySamples === undefined;
  return learning?.environment === 'identified'
    && (r.restoredFrom === 'networkReturn' || (r.restoredFrom === 'cache'
      && (learning.persistence === 'enabled' || learning.persistence === 'retryPending')))
    && count(r.restoredOutcomes) && r.restoredOutcomes <= r.outcomes && r.outcomes <= 10
    && count(r.restoredDelaySamples) && r.restoredDelaySamples <= r.delaySamples && r.delaySamples <= 10
    && r.restoredOutcomes + r.restoredDelaySamples > 0;
}

export function learningText(l: Learning) {
  if (!validLearning(l)) return '';
  if (l.environment === 'temporary') return 'Temporary history · Network unidentified';
  const network = l.primaryInterfaceKind === 'unknown' ? 'Network identified' : phaseLabel(l.primaryInterfaceKind);
  return network + ' · ' + persistenceLabels[l.persistence];
}

export function restoredText(r: Recent) {
  const from = r.restoredFrom === 'networkReturn' ? 'Same network' : 'From cache';
  const parts = [from];
  if (r.restoredOutcomes) parts.push(r.restoredOutcomes + (r.restoredOutcomes === 1 ? ' outcome' : ' outcomes'));
  if (r.restoredDelaySamples) parts.push(r.restoredDelaySamples + (r.restoredDelaySamples === 1 ? ' delay sample' : ' delay samples'));
  return parts.join(' · ');
}

function validCandidate(c: Candidate, learning: Learning | undefined) {
  const r = c?.recent;
  return validDisplayName(c?.name) && typeof c.reason === 'string' && Object.hasOwn(candidateReasons, c.reason)
    && [c.alive, c.eligible, c.nested].every(v => typeof v === 'boolean')
    && (!c.eligible || c.alive) && count(c.penalty) && count(c.probePenalty)
    && nullable(c.probeDelayMs) && nullable(c.adjustedDelayMs)
    && validPenaltySource(c.penaltySource, c.probePenalty, c.penalty, c.probeDelayMs, c.adjustedDelayMs)
    && (r === null || (count(r?.outcomes) && count(r.failures) && r.failures <= r.outcomes && count(r.delaySamples)
      && nullable(r.adjustedDialMs) && nullable(r.penaltyRemainingMs) && validRestoration(r, learning)));
}

export function isDecision(value: unknown, instance: string, group: string, network: Transport,
  scope: Scope = 'group'): value is SmartDecision {
  const d = value as SmartDecision;
  if (d?.schemaVersion !== 1 || d.instanceId !== instance || !isFlowId(instance) || d.group !== group
    || !validName(group) || d.network !== network || typeof d.reason !== 'string' || !Object.hasOwn(reasons, d.reason)
    || !count(d.toleranceMs) || !count(d.total) || (d.previous !== null && !validDisplayName(d.previous))
    || !Array.isArray(d.candidates) || d.candidates.length !== Math.min(d.total, 128)
    || d.truncated !== (d.total > 128) || !validLearning(d.learning)
    || !d.candidates.every(c => validCandidate(c, d.learning))
    || new Set(d.candidates.map(c => c.name)).size !== d.candidates.length) return false;
  if ((scope !== 'group' && scope !== 'domain' && scope !== 'ip') || (d.scope ?? 'group') !== scope
    || !matchesExplanation(d)) return false;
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

export type Scope = 'group' | 'domain' | 'ip';
export interface PreviewTarget {
  host: string;
  port: number;
  scope: Exclude<Scope, 'group'>;
}

// No URL, credentials, path, zone ID, search or fragment. URL parses the
// IPv6 literal locally. Restrict the grammar before invoking its normalizer.
export function previewTarget(input: string, port: string): PreviewTarget | undefined {
  if (!/^[1-9]\d{0,4}$/.test(port) || Number(port) > 65535) return;
  if (!/^[a-zA-Z0-9.:-]+$/.test(input)) return;
  const host = input.toLowerCase().replace(/\.$/, '');
  if (!host || host.length > 253) return;
  if (host.includes(':')) {
    if (input.endsWith('.') || !/^[a-f0-9:.]+$/.test(host) || !URL.canParse('http://[' + host + ']/')) return;
    return { host, port: Number(port), scope: 'ip' };
  }
  const labels = host.split('.');
  if (/^[0-9.]+$/.test(host)) {
    if (labels.length !== 4 || labels.some(part => !/^(0|[1-9]\d{0,2})$/.test(part) || Number(part) > 255)) return;
    return { host, port: Number(port), scope: 'ip' };
  }
  if (labels.some(label => !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label)) || /^\d+$/.test(labels.at(-1)!)) return;
  return { host, port: Number(port), scope: 'domain' };
}

const basis = {
  onlyHealthy: 'Only one member was eligible by health',
  providerOrder: 'Equal scores, resolved by provider order',
  lowestScore: 'Lowest penalty, then shortest known delay',
  learnedPenalty: 'Real connections raised the leading member’s penalty',
  learnedDelay: 'Real connection times changed the lead',
  tolerance: 'The previous choice stayed within tolerance',
  udpEligibility: 'The first choice could not carry UDP',
  association: 'The UDP association kept its member without scoring again',
};
interface Scores {
  probePosition: number;
  scorePosition: number;
  probePenalty: number;
  probeLeaderPenalty: number;
  probeLeaderPenaltySource?: PenaltySource;
  probeDelayMs: number | null;
  probeLeaderDelayMs: number | null;
  scoreDelayMs: number | null;
  penalty: number;
  adjustedDelayMs: number | null;
  toleranceMs: number;
}
export interface SmartChoice {
  basis: keyof typeof basis;
  network: Transport;
  scope: Scope;
  position: number;
  total: number;
  scores?: Scores;
}

const penalties = {
  slowDial: 'Slow setup raised the penalty',
  failures: 'Repeated failures raised the penalty',
  both: 'Slow setup and repeated failures raised the penalty',
};
type PenaltySource = keyof typeof penalties;
export const penaltyText = (source: PenaltySource) => penalties[source];

function validPenaltySource(source: unknown, base: number, final: number, probe: number | null, delay: number | null) {
  if (final < base) return false;
  if (source === undefined) return true;
  if (source === 'failures') return final - base >= 2;
  if (probe !== null || delay === null) return false;
  return source === 'slowDial' ? final - base === 1 : source === 'both' && final - base >= 3;
}

const position = (n: unknown, total: number) => count(n) && n > 0 && n <= total;

export function isSmartChoice(value: unknown): value is SmartChoice {
  const c = value as SmartChoice;
  if (!count(c?.total) || !position(c.position, c.total) || (c.network !== 'tcp' && c.network !== 'udp')
    || (c.scope !== 'domain' && c.scope !== 'group' && c.scope !== 'ip')
    || typeof c.basis !== 'string' || !Object.hasOwn(basis,c.basis)) return false;
  const s = c.scores;
  if (c.basis === 'association') return c.network === 'udp' && c.scope === 'group' && s === undefined;
  if (!s || !position(s.probePosition,c.total) || !position(s.scorePosition,c.total)
    || ![s.probePenalty,s.probeLeaderPenalty,s.penalty,s.toleranceMs].every(count)
    || ![s.probeDelayMs,s.probeLeaderDelayMs,s.scoreDelayMs,s.adjustedDelayMs].every(nullable)
    || !validPenaltySource(s.probeLeaderPenaltySource,s.probePenalty,s.probeLeaderPenalty,s.probeDelayMs,s.probeLeaderDelayMs)) return false;
  if (s.probePosition === c.position && (s.probeLeaderPenalty !== s.penalty || s.probeLeaderDelayMs !== s.adjustedDelayMs)) return false;
  if (s.scorePosition === c.position && s.scoreDelayMs !== s.adjustedDelayMs) return false;
  if (c.basis === 'udpEligibility') return c.network === 'udp' && c.total > 1;
  if (c.basis === 'tolerance') return c.position !== s.scorePosition;
  if (c.position !== s.scorePosition) return false;
  if (c.basis === 'learnedPenalty') return s.probePosition !== c.position && s.probeLeaderPenalty > s.probePenalty;
  if (c.basis === 'learnedDelay') return s.probePosition !== c.position && s.probeLeaderPenalty === s.probePenalty;
  return s.probePosition === c.position && (c.total > 1 || c.basis === 'onlyHealthy');
}

export function choiceReason(c: SmartChoice) {
  const s = c.scores;
  return c.basis === 'learnedPenalty' && s?.probeLeaderPenaltySource
    ? penaltyText(s.probeLeaderPenaltySource) + ' for #' + s.probePosition : basis[c.basis];
}

export function choiceText(c: SmartChoice) {
  if (!isSmartChoice(c)) return '';
  const scope = { domain: 'domain', ip: 'IP', group: 'group' }[c.scope];
  const lead = 'Smart ' + c.network.toUpperCase() + ' · ' + scope + ' · #' + c.position + ' of ' + c.total + '. ' + choiceReason(c) + '.';
  const s = c.scores;
  if (!s) return lead;
  const delay = (ms: number | null) => ms === null ? 'unmeasured' : ms + ' ms';
  const change = s.probeLeaderPenalty !== s.probePenalty ? ' · penalty ' + s.probePenalty + ' → ' + s.probeLeaderPenalty : '';
  const time = s.probeLeaderDelayMs !== s.probeDelayMs ? ' · delay ' + delay(s.probeDelayMs) + ' → ' + delay(s.probeLeaderDelayMs) : '';
  const tolerance = c.basis === 'tolerance' ? ' · tolerance ' + s.toleranceMs + ' ms' : '';
  const stages = s.probePosition !== s.scorePosition || s.scorePosition !== c.position || change || time
    ? ' Before learning #' + s.probePosition + change + time + '. After learning #' + s.scorePosition
      + (s.scoreDelayMs === null || s.scorePosition === c.position ? '' : ' (' + delay(s.scoreDelayMs) + ')') + tolerance + '.'
    : '';
  return lead + stages + ' Selected penalty ' + s.penalty + ' · delay ' + delay(s.adjustedDelayMs) + '.';
}

function matchesExplanation(d: SmartDecision) {
  const trace = d.explanation;
  if (trace === undefined) return d.scope === undefined || d.scope === 'group';
  if (d.scope === undefined || d.scope === null) return false;
  const positions = d.candidates.map(c => c.position);
  if (!positions.every(i => position(i,d.total)) || new Set(positions).size !== positions.length) return false;
  if (!d.selected) return trace === null;
  const first = d.candidates[0];
  if (!first || !isSmartChoice(trace) || trace.network !== d.network || trace.scope !== d.scope || trace.total !== d.total
    || trace.position !== first.position || !trace.scores || trace.scores.toleranceMs !== d.toleranceMs
    || trace.scores.penalty !== first.penalty || trace.scores.adjustedDelayMs !== first.adjustedDelayMs) return false;
  const s = trace.scores;
  const probe = d.candidates.find(c => c.position === s.probePosition);
  const best = d.candidates.find(c => c.position === s.scorePosition);
  return (!probe || (probe.alive && probe.probePenalty === s.probePenalty && probe.probeDelayMs === s.probeDelayMs
    && probe.penalty === s.probeLeaderPenalty && probe.penaltySource === s.probeLeaderPenaltySource
    && probe.adjustedDelayMs === s.probeLeaderDelayMs))
    && (!best || (best.alive && best.adjustedDelayMs === s.scoreDelayMs));
}

// The report may also receive an older summary with no per-member telemetry.
// Verify every field interpolated into shared text independently of the UI.
export function reportableDecision(d: SmartDecision, instance: string) {
  if (d.instanceId !== instance || (d.network !== 'tcp' && d.network !== 'udp')) return false;
  if (d.scope !== undefined || d.explanation !== undefined || d.learning !== undefined) {
    return isDecision(d, instance, d.group, d.network, d.scope);
  }
  return count(d.total) && count(d.toleranceMs) && typeof d.reason === 'string' && Object.hasOwn(reasons, d.reason)
    && Array.isArray(d.candidates) && d.candidates.length <= 128
    && d.candidates.every(c => count(c?.penalty) && nullable(c.adjustedDelayMs));
}
