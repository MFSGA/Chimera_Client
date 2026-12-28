import assert from 'node:assert/strict';
import test from 'node:test';
import { isOverview, labels, timeline, contextNote } from '../src/features/diagnostics/overview.ts';

const id = '00000000-0000-4000-8000-000000000001';
const snapshot = {
  instanceId: '00000000-0000-4000-8000-000000000002', schemaVersion: 1,
  configVersion: 0, policyVersion: 4, networkVersion: 2, capturedAtMs: 2000,
  phase: 'trafficVerified', dnsStatus: 'disabled', tunStatus: 'unsupported',
  attempts: [{ flowId: id, recordedAtMs: 1000, outcome: 'staleNetworkDiscarded' }],
  closures: [{ flowId: id, closedAtMs: 1100, endReason: 'networkChanged' }],
};

test('bounded overview requires the version, instance, event IDs and timestamps', () => {
  assert.equal(isOverview(snapshot), true);
  for (const patch of [
    { schemaVersion: 2 }, { instanceId: undefined }, { policyVersion: -1 }, { phase: null },
    { attempts: [null] }, { closures: Array(17).fill(snapshot.closures[0]) },
    { attempts: [{ ...snapshot.attempts[0], flowId: '../configs' }] },
    { closures: [{ ...snapshot.closures[0], closedAtMs: NaN }] },
  ]) assert.equal(isOverview({ ...snapshot, ...patch }), false);
  assert.deepEqual(timeline(snapshot).map(e => e.kind), ['Closure', 'Attempt']);
});

test('health is separate from event evidence and drops unknown provider text', () => {
  assert.deepEqual(labels(snapshot), { network: 'Traffic verified', dns: 'Monitoring off', tun: 'Not compiled' });
  const unsafe = { ...snapshot, dnsStatus: 'private.example', tunStatus: '__proto__', phase: 'constructor' };
  assert.doesNotMatch(contextNote(unsafe, snapshot), /private|__proto__|constructor|00000000/);
  for (const key of ['instanceId', 'networkVersion', 'configVersion', 'policyVersion']) {
    const note = contextNote(snapshot, { ...snapshot, [key]: 99 });
    assert.match(note, /changed/);
    assert.doesNotMatch(note, /Traffic verified/);
  }
});

test('the optional rule summary uses only bounded counts and never echoes a rule', async () => {
  const { routingNote } = await import('../src/features/diagnostics/overview.ts');
  const { redactedReport } = await import('../src/features/diagnostics/report.ts');
  const routing = {
    ruleCount: 104, indexedDomainRules: 100, inlineRules: 1, unreachableRules: 2,
    payload: 'secret.example', interface: 'private-interface',
  };
  const current = { ...snapshot, routing };
  assert.equal(isOverview(current), true);
  assert.equal(routingNote(snapshot), undefined);
  assert.doesNotMatch(redactedReport(snapshot, [], 'unknown'), /Routing rules/);
  const note = routingNote(current);
  assert.match(note, /104.*100.*2 rules.*MATCH/);
  const report = redactedReport(current, [], 'unknown');
  assert.ok(report.includes(note));
  assert.doesNotMatch(report, /secret\.example|private-interface/);
  assert.doesNotMatch(routingNote({ ...snapshot, routing: { ...routing, unreachableRules: 0 } }), /MATCH/);
  assert.match(routingNote({ ...snapshot, routing: { ...routing, unreachableRules: 1 } }), /1 rule follows/);
  for (const value of [
    null, {}, { ...routing, ruleCount: 2 }, { ...routing, indexedDomainRules: -1 },
    { ...routing, inlineRules: 0.5 }, { ...routing, ruleCount: Number.MAX_SAFE_INTEGER + 1 },
    { ...routing, unreachableRules: 'secret.example' },
  ]) {
    const invalid = { ...snapshot, routing: value };
    assert.equal(isOverview(invalid), false);
    assert.equal(routingNote(invalid), undefined);
    assert.doesNotMatch(redactedReport(invalid, [], 'unknown'), /secret\.example|Routing rules/);
  }
});
