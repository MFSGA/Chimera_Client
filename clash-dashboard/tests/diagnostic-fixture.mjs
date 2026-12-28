import { randomUUID } from 'node:crypto';
import { recordRound } from '../src/features/diagnostics/attribution.ts';

export const target = 'www.gstatic.com';
export const other = 'www.cloudflare.com';
export const snapshot = {
  schemaVersion: 1, instanceId: randomUUID(), capturedAtMs: 1_000_000,
  configVersion: 3, policyVersion: 7, networkVersion: 4, phase: 'trafficVerified',
  dnsStatus: 'unknown', tunStatus: 'inactive', attempts: [], closures: [],
};

export function sample(proxies = {}, {
  dns = 'resolved', direct = dns === 'resolved' ? 'verified' : 'skipped',
  host = target, offset = 5000,
} = {}) {
  const { instanceId, configVersion, networkVersion, policyVersion } = snapshot;
  const sent = { instanceId, configVersion, policyVersion, networkVersion, requestId: randomUUID(),
    target: host, proxies: Object.keys(proxies) };
  const reply = { ...sent, schemaVersion: 1, startedAtMs: snapshot.capturedAtMs + offset, elapsedMs: 5000,
    dns: { status: dns, elapsedMs: 1 }, direct: { status: direct, elapsedMs: 0 },
    proxies: Object.values(proxies).map(ms => typeof ms === 'number'
      ? { status: 'verified', elapsedMs: ms } : { status: ms, elapsedMs: 100 }) };
  return { sent, reply };
}

export function add(history, proxies, opts) {
  const { sent, reply } = sample(proxies, { offset: history.length
    ? history[0].result.startedAtMs - snapshot.capturedAtMs + 6000 : 5000, ...opts });
  const rounds = recordRound(snapshot, history, sent, reply);
  if (!rounds) throw new Error('Invalid test sample');
  return rounds;
}
