import { labels, sameRuntime, type Overview } from './overview.ts';
import { isComparison, nextCheck, type Comparison, type ProbeRequest } from './probe.ts';

const windowMs = 120_000;
export const snapshotLifetime = 300_000;

export interface Round {
  result: Comparison;
  names: readonly string[];
}

// The controller has its own clock. Compare its timestamps with one another.
// The page separately expires the whole snapshot on a local timer.
export function recordRound(snapshot: Overview, history: readonly Round[], sent: ProbeRequest, reply: unknown): Round[] | undefined {
  if (!sameRuntime(snapshot, sent) || !isComparison(reply, sent)) return;
  const at = reply.startedAtMs;
  if (at < snapshot.capturedAtMs || at - snapshot.capturedAtMs > snapshotLifetime
    || (history.length && at <= history[0].result.startedAtMs)
    || history.some(r => r.result.requestId === reply.requestId)) return;
  const prior = history.slice(0, 7).filter(({ result }) => sameRuntime(snapshot, result)
    && result.startedAtMs >= at - windowMs && result.startedAtMs < at);
  // Keep only the known fields. Future controller extensions may carry raw
  // errors or large payloads that do not belong in the in-memory sample.
  const { instanceId, configVersion, policyVersion, networkVersion, target, requestId } = sent;
  const step = <T extends string>({ status, elapsedMs }: { status: T; elapsedMs: number }) => ({ status, elapsedMs });
  const result: Comparison = {
    schemaVersion: 1, instanceId, configVersion, policyVersion, networkVersion, target, requestId,
    startedAtMs: at, elapsedMs: reply.elapsedMs, dns: step(reply.dns), direct: step(reply.direct),
    proxies: reply.proxies.map(p => step(p)),
  };
  return [{ result, names: [...sent.proxies] }, ...prior];
}

export function unstableNetwork(snapshot: Overview) {
  return ['recovering', 'waitingForNetwork', 'degraded'].includes(snapshot.phase);
}

interface Finding {
  level: 'Observed' | 'Likely' | 'Uncertain' | 'Mixed evidence';
  title: string;
  evidence: string[];
  limit: string;
  next: string;
}

/** Anonymous events describe failure stages only. Never use them as per-node scores. */
export function attributeSnapshot(snapshot: Overview): Finding {
  const recent = (at: number) => at <= snapshot.capturedAtMs && at >= snapshot.capturedAtMs - windowMs;
  const planning = new Set<string>(), dialing = new Set<string>(), io = new Set<string>(), changes = new Set<string>();
  for (const event of snapshot.attempts) {
    if (!recent(event.recordedAtMs)) continue;
    if (event.outcome === 'pathPlanningFailed') planning.add(event.flowId);
    if (event.outcome === 'dialFailed') dialing.add(event.flowId);
    if (event.outcome === 'staleNetworkDiscarded') changes.add(event.flowId);
  }
  for (const event of snapshot.closures) {
    if (!recent(event.closedAtMs)) continue;
    if (event.endReason === 'ioError') io.add(event.flowId);
    if (event.endReason === 'networkChanged') changes.add(event.flowId);
  }
  const evidence: string[] = [];
  const count = new Set([...planning, ...dialing, ...io]).size;
  if (count) {
    const stages = [planning.size && planning.size + ' planning', dialing.size && dialing.size + ' dial',
      io.size && io.size + ' I/O'].filter(Boolean).join(' · ');
    evidence.push(count + (count === 1 ? ' flow' : ' flows') + ' with errors in the last 2 min (' + stages + ').');
  }
  if (changes.size) evidence.push('A network change affected ' + changes.size + (changes.size === 1 ? ' flow.' : ' flows.'));
  const dnsIssue = ['degraded', 'unavailable'].includes(snapshot.dnsStatus);
  if (dnsIssue) evidence.push('Passive DNS health was ' + labels(snapshot).dns.toLowerCase() + '.');
  if (unstableNetwork(snapshot)) return {
    title: 'Check the local network first', level: 'Uncertain',
    evidence: ['Network state at capture was “' + labels(snapshot).network + '”.', ...evidence],
    limit: 'Earlier errors can belong to a previous route. A shared outage is unproven.',
    next: 'Refresh after the network settles before comparing nodes.',
  };
  if (dnsIssue) return {
    title: 'DNS needs attention', level: 'Observed', evidence,
    limit: 'Main and fallback health does not identify the resolver or target of a failed flow.',
    next: 'Compare a target to check local resolution and a proxy independently.',
  };
  if (count) return {
    title: [planning, dialing, io].filter(s => s.size).length > 1 ? 'Errors at multiple stages'
      : planning.size ? 'Path planning failed' : dialing.size ? 'Connections failed during dialing' : 'I/O errors after setup',
    level: 'Observed', evidence,
    limit: 'Events may overlap or predate a network change. They identify neither a failing proxy nor a failure rate.',
    next: planning.size ? 'Inspect a planning failure for a missing mapping, interface or outbound.'
      : 'Inspect one affected flow before comparing paths.',
  };
  return {
    title: changes.size ? 'The network changed' : 'No specific fault isolated', level: 'Uncertain', evidence,
    limit: 'The snapshot covers a limited event history. Earlier issues may be absent.',
    next: changes.size ? 'Inspect a new flow on the current network.' : 'Inspect a flow or run a comparison if the issue persists.',
  };
}

// Only matched paths can give context across targets. Older outcomes never
// replace the measurements the user just requested.
function contrast(current: Round, older: Round[], sameHost: boolean): string {
  let repeated = false, changed = false;
  const compare = (status: string, name?: string) => {
    if (status === 'verified' || status === 'skipped') return;
    // A different set of proxies may have been selected between two checks.
    // Stop on this path's newest comparable outcome, even if it was a failure.
    for (const prior of older) {
      if ((prior.result.target === current.result.target) !== sameHost) continue;
      const step = name === undefined ? prior.result.direct : prior.result.proxies[prior.names.indexOf(name)];
      if (!step || step.status === 'skipped') continue;
      if (step.status === 'verified') changed = true;
      else repeated = true;
      break;
    }
  };
  compare(current.result.direct.status);
  current.names.forEach((name, i) => compare(current.result.proxies[i].status, name));
  const notes: string[] = [];
  if (changed) notes.push(sameHost
    ? 'A failing path verified TLS in a prior check of this host. Its behavior changed.'
    : 'A failing path verified TLS for the other host. Destination or timing may matter.');
  if (repeated && !sameHost) notes.push('A matching path failed for both hosts. Check what they share.');
  return notes.join(' ');
}

export function attributeTarget(snapshot: Overview, rounds: readonly Round[]): Finding {
  const [current, ...older] = rounds;
  const result = current.result;
  const dns = result.dns.status;
  const local = dns === 'resolved';
  const direct = result.direct.status === 'verified';
  const verified = result.proxies.filter(s => s.status === 'verified').length;
  const failed = result.proxies.length - verified;
  const evidence: string[] = [];
  const weakDns = ['degraded', 'unavailable'].includes(snapshot.dnsStatus);
  const conflict = (weakDns && local) || (snapshot.dnsStatus === 'healthy' && !local && dns !== 'blocked');
  if (conflict) evidence.push('Passive DNS and this lookup differ. The resolver, time or cache can differ too.');
  else if (weakDns && !local && dns !== 'blocked') evidence.push('The earlier DNS health snapshot also showed problems.');
  for (const sameHost of [true, false]) {
    const note = contrast(current, older, sameHost);
    if (note) evidence.push(note);
  }
  if (unstableNetwork(snapshot)) evidence.push('The network was unsettled at capture. Refresh before choosing a backup.');
  const finding = (level: Finding['level'], title: string, limit: string): Finding => ({
    title, evidence, next: nextCheck(result), limit,
    level: unstableNetwork(snapshot) ? 'Uncertain' : conflict ? 'Mixed evidence' : level,
  });
  if (!local) {
    if (dns === 'blocked') return finding('Observed', 'Address policy stopped DIRECT',
      'A restricted or synthetic answer can be intentional. The direct path was never dialed.');
    if (verified) evidence.push('A proxy reached the same host despite the local lookup result.');
    if (failed) evidence.push('A proxy check also failed. Its cause is unresolved.');
    return finding(weakDns || verified ? 'Likely' : 'Uncertain',
      dns === 'noAddress' ? 'No usable local DNS answer' : 'Local resolution is suspect',
      'A missing answer can be specific to this host. Proxy DNS can follow another route.');
  }
  if (!direct && !verified) return finding('Uncertain', 'No verified path to this host',
    'Target availability, DNS answers and shared routing remain possible causes.');
  if (!direct) {
    if (failed) evidence.push('Some proxy paths also failed. They may have a separate issue.');
    return finding('Likely', 'DIRECT needs investigation',
      'The proxy reached this host, possibly using a different address.');
  }
  if (failed) return finding('Likely', 'The failure is specific to tested proxy paths',
    'This host may treat exits differently. A failed handshake alone cannot identify a broken node.');
  return finding('Observed', 'TLS succeeded on all tested paths',
    'An earlier connection error or an application problem can still exist.');
}
