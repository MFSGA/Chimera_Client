import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import test from 'node:test';
import { attributeSnapshot, attributeTarget, recordRound } from '../src/features/diagnostics/attribution.ts';
import { add, other, sample, snapshot } from './diagnostic-fixture.mjs';

const flowId = randomUUID();
const now = snapshot.capturedAtMs;
const attempt = (outcome, recordedAtMs = now) => ({ flowId, outcome, recordedAtMs });
const closure = (endReason, closedAtMs = now) => ({ flowId, endReason, closedAtMs });

test('passive evidence counts distinct flow IDs and separates simultaneous failure stages', () => {
  const issue = attributeSnapshot({ ...snapshot, attempts: [
    attempt('dialFailed'), attempt('dialFailed'), { ...attempt('pathPlanningFailed'), flowId: randomUUID() },
  ], closures: [closure('ioError'), closure('networkChanged')] });
  assert.match(issue.title, /multiple stages/);
  assert.match(issue.evidence.join(' '), /2 flows.*1 planning.*1 dial.*1 I\/O/);
  assert.match(issue.evidence.join(' '), /network change/);
  assert.doesNotMatch(JSON.stringify(issue), new RegExp(flowId + '|%'));
});

test('passive evidence ignores old or future events, unknown labels and ordinary closure triggers', () => {
  const issue = attributeSnapshot({ ...snapshot, phase: 'private', dnsStatus: 'private',
    attempts: [attempt('staleDecisionDiscarded'), attempt('private'), attempt('dialFailed', now - 120001)],
    closures: ['idleTimeout', 'controllerRequested', 'outboundClosed', 'completed', 'outboundChanged', 'private']
      .map(r => closure(r)).concat(closure('ioError', now + 1)),
  });
  assert.deepEqual(issue, attributeSnapshot(snapshot));
  assert.equal(issue.level, 'Uncertain');
  assert.doesNotMatch(JSON.stringify(issue), /private/);
  assert.match(attributeSnapshot({ ...snapshot, attempts: [attempt('staleNetworkDiscarded')] }).title, /network changed/);
  assert.match(attributeSnapshot({ ...snapshot, attempts: [attempt('pathPlanningFailed')] }).title, /planning/);
});

test('unsettled network takes priority and preserves DNS and dial signals without blaming a node', () => {
  for (const phase of ['waitingForNetwork', 'recovering', 'degraded']) {
    const o = { ...snapshot, phase, dnsStatus: 'degraded', attempts: [attempt('dialFailed')] };
    const issue = attributeSnapshot(o);
    assert.equal(issue.level, 'Uncertain');
    assert.match(issue.evidence.join(' '), /1 dial.*DNS/);
    const active = attributeTarget(o, add([], { A: 'refused', B: 55 }));
    assert.equal(active.level, 'Uncertain');
    assert.match(active.evidence.join(' '), /lookup differ.*unsettled/);
  }
});

test('DNS disagreement retains both sources and never treats a skipped DIRECT as failed', () => {
  for (const status of ['failed', 'noAddress', 'timedOut']) {
    const rounds = add([], { A: 101 }, { dns: status });
    const mixed = attributeTarget({ ...snapshot, dnsStatus: 'healthy' }, rounds);
    assert.equal(mixed.level, 'Mixed evidence');
    assert.match(mixed.evidence.join(' '), /lookup differ/);
    assert.doesNotMatch(mixed.title, /DIRECT/);
    assert.equal(attributeTarget(snapshot, rounds).level, 'Likely');
    assert.equal(attributeTarget(snapshot, add([], {}, { dns: status })).level, 'Uncertain');
  }
  assert.equal(attributeTarget({ ...snapshot, dnsStatus: 'unavailable' }, add([], {})).level, 'Mixed evidence');
  assert.match(attributeTarget(snapshot, add([], {}, { dns: 'blocked' })).limit, /never dialed/);
});

test('successful controls narrow the scope. No path success leaves the cause uncertain', () => {
  const assess = (proxies, direct) => attributeTarget(snapshot, add([], proxies, { direct }));
  assert.match(assess({ A: 'tlsFailed' }, 'verified').title, /proxy paths/);
  assert.match(assess({ A: 0 }, 'unreachable').title, /DIRECT/);
  assert.equal(assess({ A: 'refused' }, 'tlsFailed').level, 'Uncertain');
  assert.match(assess({}, 'verified').limit, /application/);
  assert.match(assess({ A: 'refused', B: 0 }, 'timedOut').evidence.join(' '), /also failed/);
});

test('cross-target comparisons match names after reorder and preserve competing explanations', () => {
  const history = add([], { A: 10, B: 'refused' });
  const change = attributeTarget(snapshot, add(history, { B: 'tlsFailed', A: 'timedOut' }, { host: other }));
  assert.match(change.evidence.join(' '), /other host.*both hosts/);
  assert.deepEqual(attributeTarget(snapshot, add(history, { C: 'refused' }, { host: other })).evidence, []);
  assert.match(attributeTarget(snapshot, add(history, { A: 'dialFailed' })).evidence.join(' '), /prior check/);
});

test('observations reject mismatched context, repeated IDs, backwards time and expired evidence', () => {
  const { sent, reply } = sample({ A: 0 });
  const record = (s, r) => recordRound(snapshot, [], s, r);
  for (const key of ['networkVersion', 'configVersion', 'policyVersion', 'instanceId']) {
    const patch = { [key]: key === 'instanceId' ? randomUUID() : 1234 };
    assert.equal(record({ ...sent, ...patch }, { ...reply, ...patch }), undefined);
    assert.equal(record(sent, { ...reply, ...patch }), undefined);
  }
  for (const startedAtMs of [now - 1, now + 300001]) assert.equal(record(sent, { ...reply, startedAtMs }), undefined);
  const history = record(sent, reply);
  assert.equal(recordRound(snapshot, history, sent, { ...reply, startedAtMs: now + 6000 }), undefined);
  const earlier = sample({}, { offset: 1 });
  assert.equal(recordRound(snapshot, history, earlier.sent, earlier.reply), undefined);
});

test('history has a hard cap, two-minute comparison window and no unrecognized fields', () => {
  const { sent, reply } = sample({ A: 1 });
  reply.raw = reply.proxies[0].error = 'private';
  const history = recordRound(snapshot, [], sent, reply);
  sent.proxies[0] = 'private';
  reply.proxies[0].status = 'refused';
  assert.doesNotMatch(JSON.stringify(history), /private|refused/);
  let next = history;
  for (let i = 0; i < 30; i++) next = add(next, { A: i });
  assert.equal(next.length, 8);
  assert.equal(add(history, {}, { offset: 125001 }).length, 1);
});

test('each failing path uses its latest comparable check even if another node was tested in between', () => {
  for (const host of [undefined, other]) {
    const old = add([], { A: 20, B: 10 }, { host });
    const recent = add(old, { B: 'refused' }, { host });
    const current = add(recent, { B: 'tlsFailed', A: 'refused' });
    const issue = attributeTarget(snapshot, current);
    assert.match(issue.evidence.join(' '), host ? /other host.*both hosts/ : /prior check/);
    const onlyB = attributeTarget(snapshot, add(recent, { B: 'dialFailed' }));
    assert.doesNotMatch(onlyB.evidence.join(' '), /verified TLS/);
  }
});

test('a skipped direct path cannot replace the last comparable direct check', () => {
  const history = add(add([], {}), {}, { dns: 'blocked' });
  const issue = attributeTarget(snapshot, add(history, {}, { direct: 'refused' }));
  assert.match(issue.evidence.join(' '), /prior check/);
});
