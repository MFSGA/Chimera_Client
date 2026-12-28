import { attemptAdvice, matchesAttempt, type AttemptCause } from './fault.ts';
import { labels, sameRuntime, type Overview } from './overview.ts';
import { copyStep, isComparison, nextCheck, passed, type Comparison, type Path, type ProbeRequest } from './probe.ts';
import { copyScope, sameScope, type Service } from './probeScope.ts';

const windowMs = 120_000;
export const snapshotLifetime = 300_000;

export interface Round {
  result: Comparison;
  names: readonly string[];
}

// The controller has its own clock. Compare its timestamps with one another.
// The page separately expires the whole snapshot on a local timer.
export function recordRound(snapshot: Overview, history: readonly Round[], sent: ProbeRequest, reply: unknown, service?: Service): Round[] | undefined {
  if (!sameRuntime(snapshot, sent) || !isComparison(reply, sent, service)) return;
  const at = reply.startedAtMs;
  if (at < snapshot.capturedAtMs || at - snapshot.capturedAtMs > snapshotLifetime
    || (history.length && at <= history[0].result.startedAtMs)
    || history.some(r => r.result.requestId === reply.requestId)) return;
  const prior = history.slice(0, 7).filter(({ result }) => sameRuntime(snapshot, result)
    && sameScope(result, sent) && result.serviceId === sent.serviceId
    && result.startedAtMs >= at - windowMs && result.startedAtMs < at);
  // Keep only the known fields. Future controller extensions may carry raw
  // errors or large payloads that do not belong in the in-memory sample.
  const { instanceId, configVersion, policyVersion, networkVersion, target, requestId } = sent;
  const result: Comparison = {
    schemaVersion: 1, instanceId, configVersion, policyVersion, networkVersion, target, requestId,
    ...copyScope(sent), ...(service && { serviceId: service.id }),
    startedAtMs: at, elapsedMs: reply.elapsedMs, dns: copyStep(reply.dns), direct: copyStep(reply.direct),
    proxies: reply.proxies.map(copyStep),
  };
  if (reply.chainResults) result.chainResults = reply.chainResults.map(({ diagnosis, path }) => ({ diagnosis, path: copyStep(path) }));
  return [{ result, names: [...sent.proxies] }, ...prior];
}

const initializing = (snapshot: Overview) => snapshot.phase === 'observing' && snapshot.networkVersion === 0;

export function unstableNetwork(snapshot: Overview) {
  return initializing(snapshot) || ['recovering', 'waitingForNetwork', 'degraded'].includes(snapshot.phase);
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
  const causes = new Map<AttemptCause, Set<string>>();
  for (const event of snapshot.attempts) {
    if (!recent(event.recordedAtMs) || event.current === false) continue;
    if (event.cause && matchesAttempt(event.outcome,event.cause,event.current)) {
      const ids = causes.get(event.cause) ?? new Set<string>();
      ids.add(event.flowId);
      causes.set(event.cause,ids);
    }
    if (event.outcome === 'pathPlanningFailed') planning.add(event.flowId);
    if (event.outcome === 'dialFailed') dialing.add(event.flowId);
    if (event.outcome === 'staleNetworkDiscarded') changes.add(event.flowId);
  }
  for (const event of snapshot.closures) {
    // Controllers predating closure versions omit the field entirely.
    if (!recent(event.closedAtMs) || event.current === false || event.current === null) continue;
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
  for (const [cause,ids] of causes) {
    const advice = attemptAdvice(cause);
    if (advice && (causes.size > 1 || ids.size < count || io.size || unstableNetwork(snapshot)
      || ['degraded', 'unavailable'].includes(snapshot.dnsStatus))) {
      evidence.push(advice.title + ' · ' + ids.size + (ids.size === 1 ? ' flow.' : ' flows.'));
    }
  }
  const dnsIssue = ['degraded', 'unavailable'].includes(snapshot.dnsStatus);
  if (dnsIssue) evidence.push('Passive DNS health was ' + labels(snapshot).dns.toLowerCase() + '.');
  if (unstableNetwork(snapshot)) return {
    title: initializing(snapshot) ? 'Waiting for the first network observation' : 'Check the local network first',
    level: 'Uncertain',
    evidence: ['Network state at capture was “' + labels(snapshot).network + '”.', ...evidence],
    limit: 'Earlier errors can belong to a previous route. A shared outage is unproven.',
    next: 'Refresh after the network settles before comparing nodes.',
  };
  if (dnsIssue && (io.size || [...causes.keys()].some(cause =>
    !['dnsTimeout','dnsFailure','noAddress','dial','pathPlanning'].includes(cause)))) {
    return {
      title: 'DNS and connection issues', level: 'Mixed evidence', evidence,
      limit: 'A passive DNS warning alone cannot explain failures at another stage.',
      next: 'Inspect an affected flow and compare the DNS result separately.',
    };
  }
  if (dnsIssue) return {
    title: 'DNS needs attention', level: 'Observed', evidence,
    limit: 'Main and fallback health does not identify the resolver or target of a failed flow.',
    next: 'Compare a target to check local resolution and a proxy independently.',
  };
  if (causes.size === 1 && !io.size) {
    const [cause,ids] = causes.entries().next().value!;
    const advice = attemptAdvice(cause);
    if (advice && ids.size === count) return {
      title: advice.title, level: 'Observed', evidence,
      limit: 'This sample records the failure stage. It cannot identify a faulty member or establish a failure rate.',
      next: advice.hint,
    };
  }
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
  if (result.chainResults || result.serviceId) return attributeExtended(snapshot, current, older);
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

export const chainNotes = {
  reached: 'The full chain verified TLS.',
  failed: 'This front worked alone. Only another front carried the full chain.',
  inconclusive: 'The front worked alone. No chain succeeded for comparison.',
  down: 'Both checks failed. The failing hop is unknown.',
  skipped: 'The pair was skipped. It provides no reachability evidence.',
};

// Compare only complete paths, matched by the controller's selection and
// member identity. A standalone front can have a different HTTP result.
function serviceChanges(current: Round, older: Round[]) {
  const { result } = current;
  const history = older.filter(({ result: r }) => sameRuntime(r,result) && sameScope(r,result)
    && r.serviceId === result.serviceId && r.target === result.target
    && r.startedAtMs < result.startedAtMs && result.startedAtMs - r.startedAtMs <= windowMs);
  const notes = new Set<string>();
  function compare(path: Path, member?: string) {
    if (path.status === 'skipped') return;
    for (const { names, result: r } of history) {
      const i = member === undefined ? -1 : names.indexOf(member);
      const prior = member === undefined ? r.direct : r.chainResults ? r.chainResults[i]?.path : r.proxies[i];
      if (!prior || prior.status === 'skipped') continue;
      if (passed(path) !== passed(prior)) notes.add(passed(path)
        ? 'A path that failed the previous comparable check now passed.'
        : 'A failing path previously passed this service check.');
      break;
    }
  }
  if (!result.chainResults) compare(result.direct);
  current.names.forEach((name,i) => compare(result.chainResults?.[i].path ?? result.proxies[i],name));
  return [...notes];
}

function attributeExtended(snapshot: Overview, current: Round, older: Round[]): Finding {
  const { result } = current;
  const pairs = result.chainResults;
  const paths = pairs ? pairs.map(pair => pair.path) : [result.direct, ...result.proxies];
  const tried = paths.filter(p => p.status !== 'skipped');
  const verified = tried.filter(p => p.status === 'verified');
  const codes = verified.flatMap(p => p.http?.statusCode === undefined ? [] : [p.http.statusCode]);
  const expected = verified.filter(passed);
  const evidence: string[] = [];
  const limit = 'A TLS failure can include deferred proxy setup. Application recovery requires a separate confirmation.';
  const finding = (title: string, next: string, level: Finding['level'] = 'Observed'): Finding => ({
    title, next, evidence, limit, level: unstableNetwork(snapshot) ? 'Uncertain' : level,
  });
  if (unstableNetwork(snapshot)) evidence.push('The network was unsettled at capture. Refresh before choosing a backup.');
  if (pairs) {
    for (const [i, pair] of pairs.entries()) evidence.push('Pair ' + (i + 1) + ' · ' + chainNotes[pair.diagnosis]);
  }
  if (!tried.length) return finding('No public address for this check',
    'Review the local DNS answer. An address override or Fake-IP range may have prevented the check.', 'Uncertain');
  if (result.direct.reason === 'directDisabled') evidence.push('This service profile excludes DIRECT.');
  if (result.dns.status !== 'resolved') evidence.push('Local DNS did not provide a public address. Proxy DNS can differ.');
  const stage = tried.filter(p => p.status !== 'verified').map(p => p.phase === 'tls' ? 'TLS' : 'dial');
  if (stage.length) evidence.push('Failed checks by last stage · ' + stage.join(', ') + '.');
  if (codes.length) evidence.push('HTTP responses · ' + codes.join(', ') + '.');
  if (result.serviceId) evidence.push(...serviceChanges(current,older));
  if (result.serviceId && verified.length) {
    const access = codes.filter(code => code === 401 || code === 403).length;
    const limited = codes.filter(code => code === 429).length;
    const server = codes.filter(code => code >= 500).length;
    if ([access,limited,server].filter(Boolean).length > 1) return finding('Paths returned different HTTP errors',
      'Check each response separately before drawing a conclusion about the service or the network.', 'Mixed evidence');
    const level = access + limited + server === tried.length ? 'Observed' : 'Mixed evidence';
    if (access) return finding('The service returned an access response',
      'Check account access and service policy. A 401 or 403 confirms a response but cannot establish sign-in.', level);
    if (limited) return finding('The service reported rate limiting',
      'Wait for the service limit to reset before repeating the request.', level);
    if (server) return finding('A service or gateway returned a server error',
      'Compare another approved service before attributing the problem to a path.', level);
    if (expected.length === tried.length) return finding('All tested paths matched the HTTP profile',
      'Verify the affected task in the application.');
    if (!codes.length) return finding('TLS succeeded without a usable HTTP response',
      'Check the HTTP stage and whether this endpoint supports HEAD.');
    if (expected.length) return finding('Only some paths matched the HTTP profile',
      'Compare the same profile again before choosing a standby path.', 'Mixed evidence');
    if (verified.some(path => path.http?.status === 'matched')) return finding('The profile matched an HTTP error',
      'Inspect the service response before treating this path as a standby.');
    return finding('HTTP response outside the expected range',
      'Check the configured path, status range and any redirect policy. Redirects were not followed.');
  }
  if (pairs?.some(p => p.diagnosis === 'failed')) return finding('The complete chain depends on the front',
    'Recheck the same chain through both fronts before changing the selection.', 'Likely');
  if (pairs?.some(p => p.diagnosis === 'inconclusive')) return finding('The failing hop is unresolved',
    'Check the common exit or try a second approved front for comparison.', 'Uncertain');
  if (!verified.length) return finding('No complete path verified TLS',
    'Review the failing stages and compare a second target. Shared problems are still possible.', 'Uncertain');
  if (verified.length < tried.length) return finding('Only some complete paths verified TLS',
    'Review both the standalone front and the full chain before choosing a backup.', 'Mixed evidence');
  return finding('The complete chain verified TLS', 'Use an approved service check to verify HTTP separately.');
}
