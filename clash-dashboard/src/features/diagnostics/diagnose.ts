import { isFlowId } from '../../lib/flowId.ts';
import { attemptAdvice, matchesAttribution, type Attribution } from './fault.ts';
import { choiceText, isSmartChoice, type SmartChoice } from './smart.ts';

export interface Versions {
  configVersion: number;
  networkVersion: number;
  policyVersion: number;
}

export interface FlowLifecycle {
  id: string;
  state: 'active' | 'closed';
  protocol: 'tcp' | 'udp';
  startedAt: string;
  closedAt?: string;
  endReason?: string;
  upload: number;
  download: number;
}

export interface Decision extends Versions {
  flowId: string;
  outcome: string;
  failureKind?: string;
  recordedAtMs: number;
  configVersionAtCompletion?: number;
  networkVersionAtStart?: number;
  policyVersionAtStart?: number;
  outboundKind: 'direct' | 'reject' | 'named' | 'unknown';
  pathRecorded: boolean;
  smart?: SmartChoice;
}

export interface FlowDetail extends Versions {
  instanceId: string;
  flowId: string;
  lifecycle: FlowLifecycle | null;
  decision: Decision | null;
  attribution?: Attribution;
}

export interface Diagnosis {
  title: string;
  facts: string[];
  gaps: string[];
  hint: string;
  prompt: string;
  severity: 'neutral' | 'warning' | 'error';
}

const timestamp = /^\d{4}-\d{2}-\d{2}T(?:[01]\d|2[0-3]):\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$/;

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function isCount(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
}

function hasVersions(value: Record<string, unknown>) {
  return isCount(value.configVersion) && isCount(value.networkVersion) && isCount(value.policyVersion);
}

function isTime(value: unknown) {
  if (typeof value !== 'string' || !timestamp.test(value) || !Number.isFinite(Date.parse(value))) return false;
  // Date.parse can silently roll February 30 into March.
  const day = value.slice(0, 10);
  return new Date(day).toISOString().startsWith(day);
}

function isLabel(value: unknown) {
  return typeof value === 'string' && value.trim().length > 0;
}

/** Bind both independent records to the requested flow and controller instance. */
export function isFlowDetail(value: unknown, flowId: string, instanceId: string): value is FlowDetail {
  if (!isRecord(value) || !hasVersions(value)
    || typeof flowId !== 'string' || typeof instanceId !== 'string' || !isFlowId(flowId) || !isFlowId(instanceId)
    || value.flowId !== flowId || value.instanceId !== instanceId) return false;
  const { lifecycle: flow, decision } = value;
  if (flow === null && decision === null) return false;
  if (flow !== null) {
    if (!isRecord(flow) || flow.id !== flowId || !isCount(flow.upload) || !isCount(flow.download)
      || (flow.protocol !== 'tcp' && flow.protocol !== 'udp') || !isTime(flow.startedAt)) return false;
    if (flow.state === 'active') {
      if (flow.closedAt !== undefined || flow.endReason !== undefined) return false;
    } else if (flow.state !== 'closed' || (flow.closedAt !== undefined && !isTime(flow.closedAt))
      || (flow.endReason !== undefined && !isLabel(flow.endReason))) return false;
  }
  const valid = decision === null || (isRecord(decision) && hasVersions(decision) && decision.flowId === flowId
    && isCount(decision.recordedAtMs) && decision.recordedAtMs <= 8640000000000000
    && isLabel(decision.outcome) && typeof decision.pathRecorded === 'boolean'
    && (decision.configVersionAtCompletion === undefined || isCount(decision.configVersionAtCompletion))
    && (decision.networkVersionAtStart === undefined || (isCount(decision.networkVersionAtStart)
      && decision.networkVersionAtStart !== decision.networkVersion))
    && (decision.policyVersionAtStart === undefined || (isCount(decision.policyVersionAtStart)
      && decision.policyVersionAtStart !== decision.policyVersion))
    && (decision.failureKind === undefined || isLabel(decision.failureKind))
    && (decision.smart === undefined || (isSmartChoice(decision.smart)
      && (flow === null || (isRecord(flow) && flow.protocol === decision.smart.network))))
    && (decision.outboundKind === 'direct' || decision.outboundKind === 'reject'
      || decision.outboundKind === 'named' || decision.outboundKind === 'unknown'));
  return valid && (value.attribution === undefined || matchesAttribution(value as unknown as FlowDetail));
}

// The exit trigger can coincide with a failure without establishing its cause.
const closures = new Map([
  ['completed', 'The core recorded completion.'],
  ['inboundClosed', 'The inbound side closed.'],
  ['outboundClosed', 'The outbound side closed.'],
  ['idleTimeout', 'The idle timer expired.'],
  ['networkChanged', 'The closure coincided with a network change.'],
  ['outboundChanged', 'The closure coincided with an outbound change.'],
  ['ioError', 'The core recorded an I/O error.'],
  ['controllerRequested', 'The controller requested closure.'],
]);

const planning = new Map([
  ['fakeIpMappingMissing', 'The Fake-IP mapping was missing.'],
  ['ruleInterfaceResolutionFailed', 'The required interface could not be resolved.'],
  ['outboundNotFound', 'The selected outbound was missing.'],
  ['outboundPoolNotReady', 'The outbound pool was not ready.'],
  ['outboundGroupSelectionFailed', 'The group could not select a member.'],
]);

const dialing = new Map([
  ['connectionRefused', 'The dial was refused.'],
  ['connectionReset', 'The connection was reset during dialing.'],
  ['timedOut', 'The dial timed out.'],
  ['networkUnreachable', 'The network was unreachable during dialing.'],
  ['hostUnreachable', 'The host was unreachable during dialing.'],
]);

function summary(title: string, facts: string[], gaps: string[], hint: string, severity: Diagnosis['severity']): Diagnosis {
  const prompt = [
    'Explain this Chimera flow using only the evidence below. Suggest one read-only check.',
    title + '.', ...facts, ...gaps,
  ].join(' ');
  return { title, facts, gaps, hint, severity, prompt };
}

/** Only fixed phrases may cross the local preview boundary, even for future controller values. */
export function diagnose(detail: FlowDetail): Diagnosis {
  const { lifecycle: flow, decision } = detail;
  if ((flow && flow.id !== detail.flowId) || (decision && decision.flowId !== detail.flowId)) {
    return summary('Conflicting records', [], ['The flow IDs disagree.'],
      'Check the selected flow in the current controller.', 'warning');
  }
  const facts: string[] = [];
  const gaps: string[] = [];
  let title = 'Incomplete evidence';
  let severity: Diagnosis['severity'] = 'neutral';
  let hint = 'Check the application for a response.';

  if (flow) {
    const closed = flow.state === 'closed';
    title = closed ? 'Flow closed' : 'Flow active';
    const kind = flow.protocol === 'udp' ? 'UDP association' : 'TCP flow';
    facts.push(`The ${kind} was ${closed ? 'closed' : 'active'} at capture.`);
    facts.push(flow.download > 0 ? 'Download bytes were recorded.'
      : flow.upload > 0 ? 'Only upload bytes were recorded.' : 'No bytes were recorded.');
    if (closed) {
      const trigger = closures.get(flow.endReason ?? '');
      if (trigger) facts.push(trigger);
      else gaps.push('The closure trigger is unknown.');
      if (!flow.closedAt) gaps.push('The closure time is missing.');
      if (flow.endReason !== 'completed') {
        severity = 'warning';
        hint = flow.endReason === 'networkChanged'
          ? 'Compare a later flow after the network change.'
          : 'Check the local event timeline around this closure.';
      }
    }
  } else {
    gaps.push('No flow lifecycle is available.');
  }

  if (flow?.state === 'closed' && matchesAttribution(detail)) {
    switch (detail.attribution?.cause) {
      case 'transferError':
        title = 'I/O failure after setup';
        hint = 'Check the last transfer direction and closure times on both sides.';
        gaps.push('The I/O error does not identify the failing endpoint.');
        break;
      case 'idleTimeout':
        title = 'Idle timer expired';
        hint = 'Compare the application’s idle interval with the connection timeout.';
        break;
      case 'controllerClosed':
        title = 'Closed by the controller';
        hint = 'Check which controller action requested closure.';
        severity = 'neutral';
        break;
      case 'outboundChanged':
        title = 'Outbound changed';
        hint = 'Check the selection in effect when the flow closed.';
        break;
      case 'networkChanged':
        title = 'Network changed during the flow';
        break;
    }
  }
  if (!decision) {
    gaps.push('The route and connection attempt are unknown.');
    severity = 'warning';
    if (!flow || !detail.attribution) hint = 'Check whether this flow still has a recorded path decision.';
  } else {
    const { outcome, outboundKind, configVersionAtCompletion } = decision;
    const failed = outcome === 'pathPlanningFailed' || outcome === 'dialFailed';
    const discarded = outcome === 'staleNetworkDiscarded' || outcome === 'staleDecisionDiscarded';
    if (failed && flow) {
      return summary('Conflicting records', [], ['A failed attempt and a tracked flow share this ID.'],
        'Check the original records in this controller.', 'warning');
    }
    if (isSmartChoice(decision.smart)) facts.push('At selection · ' + choiceText(decision.smart));
    if (failed) {
      severity = 'error';
      title = outcome === 'dialFailed' ? 'Dial failed' : 'Path planning failed';
      const attribution = matchesAttribution(detail) ? detail.attribution : undefined;
      const advice = attemptAdvice(attribution?.cause);
      const reason = (outcome === 'pathPlanningFailed' ? planning : dialing).get(decision.failureKind ?? '');
      if (reason) facts.push(reason);
      if ((!reason && !advice) || attribution?.certainty === 'limited') gaps.push('The specific cause is unverified.');
      // Prefer the typed stage over generic I/O categories shared by multiple hops.
      if (advice && attribution?.cause !== 'dial' && attribution?.cause !== 'pathPlanning') {
        title = advice.title;
        hint = advice.hint;
      } else if (outcome === 'pathPlanningFailed') {
        hint = decision.failureKind === 'fakeIpMappingMissing'
          ? 'Check whether the application still uses a cached Fake-IP address.'
          : 'Check the routing configuration used for this attempt.';
      } else if (decision.failureKind === 'connectionRefused') {
        hint = outboundKind === 'direct'
          ? 'Check the destination port and whether the service is listening.'
          : 'Check which endpoint refused the connection before changing proxies.';
      } else if (decision.failureKind === 'timedOut') {
        hint = 'Compare another recent attempt on the same outbound for timeouts.';
      } else {
        hint = 'Check recent errors for the selected outbound.';
      }
      const related = attribution?.related;
      if (related && related.attempts > 1) {
        facts.push(related.sameCause + ' of ' + related.attempts
          + ' comparable attempts had the same failure within two minutes of this event.');
        gaps.push('The same destination, transport and logical outbound can still involve different members.');
        if (related.laterOpened) {
          facts.push('A later comparable attempt opened an outbound.');
          hint = 'Compare the later flow and check for an application response before changing routes.';
        }
      }
    } else if (discarded) {
      severity = 'warning';
      title = 'Attempt discarded';
      facts.push(outcome === 'staleNetworkDiscarded'
        ? 'The core discarded the attempt after a network change.' : 'The decision was superseded.');
    } else if (outcome === 'connected') {
      if (!flow) title = 'Outbound opened';
      facts.push(flow?.protocol === 'udp' ? 'The core opened a UDP association.' : 'The core opened the outbound.');
    } else {
      severity = 'warning';
      gaps.push('The connection outcome is unknown.');
      hint = 'Check the original decision in this controller.';
    }
    if (outboundKind === 'direct') facts.push('The logical outbound was DIRECT.');
    else if (outboundKind === 'reject') facts.push('The logical outbound was REJECT.');
    else if (outboundKind === 'named') facts.push('The logical outbound was a named target.');
    else gaps.push('The logical outbound is unknown.');
    if (decision.pathRecorded) facts.push('A local path was recorded.');
    else gaps.push('No local path was recorded.');

    const changed = configVersionAtCompletion !== undefined && configVersionAtCompletion !== decision.configVersion;
    const config = decision.configVersion !== detail.configVersion;
    const policy = decision.policyVersion !== detail.policyVersion;
    const network = decision.networkVersion !== detail.networkVersion;
    const policyChanged = decision.policyVersionAtStart !== undefined;
    const networkChanged = decision.networkVersionAtStart !== undefined;
    if (changed) facts.push('The configuration changed during the attempt.');
    if (policyChanged) facts.push('The routing policy changed during the attempt.');
    if (networkChanged) facts.push('The network changed during the attempt.');
    if (config) facts.push('The recorded configuration version differs from the current one.');
    if (policy) facts.push('The recorded policy version differs from the current one.');
    if (network) facts.push('The recorded network version differs from the current one.');
    if (changed || policyChanged || networkChanged || config || policy || network || discarded) {
      severity = 'warning';
      gaps.push('This attempt cannot establish the current path.');
      hint = 'Check a more recent flow on the current network.';
    }
  }
  gaps.push('Application success is unverified.');
  return summary(title, facts, gaps, hint, severity);
}
