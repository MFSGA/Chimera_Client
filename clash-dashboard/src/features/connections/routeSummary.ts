import type { NetworkPathDecisionRecord } from '@/lib/api/types/network';

// rule_summary() appends the matched value after a space. Never interpolate
// that value, an outbound name or arbitrary controller text into the prompt.
const rules = new Map([
  ['Domain', 'a domain rule'],
  ['DomainSuffix', 'a domain suffix rule'],
  ['DomainKeyword', 'a domain keyword rule'],
  ['DomainRegex', 'a domain regex rule'],
  ['IPCIDR', 'an IP range rule'],
  ['GeoIP', 'a GeoIP rule'],
  ['GeoSite', 'a GeoSite rule'],
  ['Match', 'a catch-all rule'],
  ['RuleSet', 'a rule set'],
  ['ProcessName', 'a process name rule'],
  ['ProcessPath', 'a process path rule'],
  ['Network', 'a network rule'],
  ['SrcPort', 'a source port rule'],
  ['DstPort', 'a destination port rule'],
]);

function describeRule(rule: string | null) {
  // Direct and global mode also produce this marker.
  if (rule === 'implicit MATCH') return 'No explicit rule was recorded.';
  const kind = typeof rule === 'string' ? rules.get(rule.split(' ', 1)[0]) : undefined;
  return kind ? `The connection matched ${kind}.` : 'The rule type is unknown.';
}

function describeOutbound(outbound: string) {
  switch (outbound) {
    case 'DIRECT': return 'The logical outbound was DIRECT.';
    case 'REJECT': return 'The logical outbound was REJECT.';
    case 'GLOBAL': return 'The logical outbound was GLOBAL. The final hop is unknown.';
    case '': return 'The logical outbound is unknown.';
    default: return 'The logical outbound was a named target. The final hop is unknown.';
  }
}

export function describeOutcome(outcome: string) {
  switch (outcome) {
    case 'connected':
      return { label: 'Connected', fact: 'The core recorded a connection.' };
    case 'dialFailed':
      return { label: 'Connection failed', fact: 'The connection failed during dialing.' };
    case 'pathPlanningFailed':
      return { label: 'Path planning failed', fact: 'Path planning failed.' };
    case 'staleNetworkDiscarded':
      return { label: 'Discarded after network change', fact: 'The attempt was discarded when the network changed.' };
    case 'staleDecisionDiscarded':
      return { label: 'Decision superseded', fact: 'The decision was superseded.' };
    default:
      return { label: 'Outcome unknown', fact: 'The outcome is unknown.' };
  }
}

// A superseded attempt is not evidence of a failed connection.
export function isFailedAttempt(record: NetworkPathDecisionRecord) {
  return record.outcome === 'dialFailed' || record.outcome === 'pathPlanningFailed';
}

const planningFailures = new Map([
  ['ruleInterfaceResolutionFailed', {
    fact: 'The required interface could not be resolved.',
    hint: 'Check whether the interface required by the rule is still available.',
  }],
  ['outboundNotFound', {
    fact: 'The selected outbound was missing.',
    hint: 'Check whether the selected outbound still exists in the configuration.',
  }],
  ['outboundPoolNotReady', {
    fact: 'The outbound pool was not ready.',
    hint: 'Check the readiness of the selected outbound and its group members.',
  }],
  ['outboundGroupSelectionFailed', {
    fact: 'The outbound group could not select a member.',
    hint: 'Check which members are available in the selected group.',
  }],
]);

function nextCheck({ outcome, route }: NetworkPathDecisionRecord, changed: boolean, skipped: boolean) {
  if (changed || outcome === 'staleNetworkDiscarded' || outcome === 'staleDecisionDiscarded') {
    return 'Check a new connection before applying this result to the current configuration.';
  }
  if (skipped) return 'Check whether the application reused an expired Fake-IP address.';
  if (route.outbound === 'REJECT') return 'Check whether the matching rule should block this traffic.';
  if (outcome === 'pathPlanningFailed') return 'Check the selected outbound and any required interface.';
  if (outcome === 'dialFailed') return 'Check the recent errors for the selected outbound.';
  if (outcome !== 'connected') return 'Check the latest connection record for a known outcome.';
  if (route.rule === 'implicit MATCH') return 'Check the routing mode. No explicit rule was recorded.';
  if (route.outbound !== 'DIRECT' && route.outbound) {
    return 'Check the connection chain to identify the final hop.';
  }
  return 'Check the application for a response. A connection alone cannot confirm one.';
}

/** Derive a local hint and a copyable prompt exclusively from fixed categories. */
export function summarizeRoute(record: NetworkPathDecisionRecord) {
  const { route, selectedPath, configVersion, configVersionAtCompletion } = record;
  const changed = Number.isSafeInteger(configVersion) && Number.isSafeInteger(configVersionAtCompletion)
    && configVersionAtCompletion !== configVersion;
  const skipped = record.failureKind === 'fakeIpMappingMissing' && route.outbound === 'notEvaluated';
  const name = selectedPath?.interface?.name;
  const { label, fact } = describeOutcome(record.outcome);
  const failure = record.outcome === 'pathPlanningFailed' && record.failureKind
    ? planningFailures.get(record.failureKind) : undefined;
  const facts = [
    skipped ? 'Route selection was skipped because the Fake-IP mapping was missing.'
      : `${describeRule(route.rule)} ${describeOutbound(route.outbound)}`,
    failure?.fact ?? fact,
    typeof name === 'string' && name ? 'A local path was recorded.' : 'No local path was recorded.',
    changed && 'The configuration changed during this attempt.',
    'The application response is unknown.',
  ].filter(Boolean).join(' ');

  const prompt = `Explain this Chimera connection using only these facts. Suggest one read-only check.\n\n${facts}`;
  const hint = failure && !changed ? failure.hint : nextCheck(record, changed, skipped);
  return { label, prompt, hint, changed, skipped };
}
