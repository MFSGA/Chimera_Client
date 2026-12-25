import type { DnsHealthSnapshot, DnsHealthGroup } from '@/lib/api/types/dns';

const states = new Map([
  ['healthy', 'Healthy'],
  ['degraded', 'Degraded'],
  ['unavailable', 'Unavailable'],
  ['unknown', 'Unknown'],
]);

function invalid(): never {
  throw new Error('Invalid DNS health snapshot');
}

// The core expires observations after 300 seconds and may also invalidate
// them on path changes. Timestamps can explain uncertainty, never override it.
function unknownReason(groups: DnsHealthGroup[], now: number) {
  let stale = false;
  let observed = false;
  for (const group of groups) {
    for (const upstream of group.upstreams) {
      const last = Math.max(upstream?.lastSuccessAt ?? 0, upstream?.lastFailureAt ?? 0);
      if (!Number.isSafeInteger(last) || last <= 0) continue;
      observed = true;
      if (upstream.status === 'unknown' && now - last > 300) stale = true;
    }
  }
  if (stale) return 'Some observations appear older than five minutes by the device clock.';
  if (!observed) return 'No observation time was reported for the main or fallback resolvers.';
  return 'Observations may be incomplete or invalidated by a network change.';
}

/** Keep only known status categories. Server addresses and raw errors stay out of the preview. */
export function summarizeDnsHealth(snapshot: DnsHealthSnapshot, now: number) {
  if (snapshot?.passive !== true || !Array.isArray(snapshot.groups)) invalid();
  const { enabled, status, groups } = snapshot;
  if (enabled === false) {
    if (status !== 'disabled' || groups.length !== 0) invalid();
  } else if (enabled !== true || !states.has(status)) invalid();

  // The overall status comes from main and fallback. Policy and bootstrap
  // groups are independent and may have user-defined names.
  const paths: DnsHealthGroup[] = [];
  const details: string[] = [];
  for (const group of groups) {
    if (typeof group?.name !== 'string') invalid();
    if (group.name !== 'main' && group.name !== 'fallback') continue;
    const state = states.get(group.status);
    if (!state || !Array.isArray(group.upstreams) || paths.some(path => path.name === group.name)) invalid();
    paths.push(group);
    details.push(`${group.name === 'main' ? 'Main' : 'Fallback'} ${state.toLowerCase()}`);
  }
  const main = paths.find(group => group.name === 'main');
  if (enabled && status !== 'unknown' && !main) invalid();

  const label = states.get(status) ?? 'Monitoring disabled';
  const scope = details.join(' · ');
  let hint: string;
  switch (status) {
    case 'disabled': hint = 'The core has no passive observations for this resolver. System DNS may still work.'; break;
    case 'unknown': hint = unknownReason(paths, now); break;
    case 'healthy': hint = 'An NXDOMAIN reply can count as a healthy exchange. Check the specific name separately.'; break;
    case 'degraded':
      hint = main?.status === 'healthy'
        ? 'Check fallback resolver reachability. The main group reported healthy exchanges.'
        : 'Check the main resolver group first. Some upstream exchanges succeeded.';
      break;
    case 'unavailable': hint = 'The core reported upstream failures. Check network reachability and resolver settings.'; break;
    default: return invalid();
  }
  const prompt = [
    'Explain this passive Chimera DNS snapshot and suggest one read-only check.',
    '',
    [label, scope, hint].filter(Boolean).join('. '),
    'This snapshot cannot verify a specific hostname.',
  ].join('\n');
  return { label, scope, hint, prompt };
}
