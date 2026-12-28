import assert from 'node:assert/strict';
import test from 'node:test';
import {
  isProbeOptions, comparisonRequest, isComparison, nextCheck,
} from '../src/features/diagnostics/probe.ts';

const snapshot = {
  instanceId: '00000000-0000-4000-8000-000000000003', configVersion: 1, policyVersion: 2, networkVersion: 4,
};
const options = {
  ...snapshot, schemaVersion: 1, targets: ['www.gstatic.com', 'www.cloudflare.com'],
  proxies: ['A', 'B', '東京', 'D'], truncated: false,
};
const [target] = options.targets;
const sent = comparisonRequest(options, target, ['東京', 'A']);
const step = status => ({ status, elapsedMs: 10 });
const result = {
  ...snapshot, schemaVersion: 1, requestId: sent.requestId, target, startedAtMs: 1000, elapsedMs: 30,
  dns: step('resolved'), direct: step('verified'), proxies: [step('timedOut'), step('verified')],
};

test('probe options bind one snapshot and expose only the two fixed hosts and bounded names', () => {
  assert.equal(isProbeOptions(options, snapshot), true);
  assert.equal(isProbeOptions({ ...options, proxies: [], targets: [target] }, snapshot), true);
  const names = Array.from({ length: 128 }, (_, i) => 'Node ' + i);
  assert.equal(isProbeOptions({ ...options, proxies: names, truncated: true }, snapshot), true);
  for (const patch of [
    { schemaVersion: 2 }, { instanceId: 'another' }, { networkVersion: 0 }, { policyVersion: 5 }, { configVersion: 5 },
    { targets: [] }, { targets: [target, target] }, { targets: ['www.gstatic.com:80'] }, { targets: ['localhost'] },
    { targets: ['https://www.gstatic.com/'] }, { proxies: ['a', 'a'] }, { proxies: ['\n'] }, { proxies: ['a\u007fb'] },
    { proxies: ['   '] }, { proxies: [null] }, { proxies: ['界'.repeat(86)] }, { proxies: [...names, 'extra'] },
    { truncated: null },
  ]) assert.equal(isProbeOptions({ ...options, ...patch }, snapshot), false);
});

test('each click sends only the confirmed target, at most three unique names and the controller context', () => {
  const names = ['B', 'A', '東京'];
  const first = comparisonRequest({ ...options, secret: 'never forward' }, target, names);
  assert.match(first.requestId, /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
  assert.notEqual(first.requestId, comparisonRequest(options, target, names).requestId);
  names.reverse();
  assert.deepEqual(first, { ...snapshot, requestId: first.requestId, target, proxies: ['B', 'A', '東京'] });
  assert.deepEqual(comparisonRequest(options, target, []).proxies, []);
  for (const proxies of [['A', 'A'], ['missing'], options.proxies]) {
    assert.throws(() => comparisonRequest(options, target, proxies));
  }
  assert.throws(() => comparisonRequest(options, 'localhost', []));
  assert.throws(() => comparisonRequest({ ...options, targets: [target] }, options.targets[1], []));
});

test('comparison rejects stale, malformed and mismatched evidence instead of relabelling proxy paths', () => {
  assert.equal(isComparison(result, sent), true);
  for (const patch of [
    { schemaVersion: 0 }, { instanceId: sent.requestId }, { configVersion: 0 }, { policyVersion: 0 },
    { networkVersion: 9 }, { requestId: snapshot.instanceId }, { target: options.targets[1] },
    { startedAtMs: 9e15 }, { elapsedMs: NaN }, { dns: step('unknown') }, { dns: null },
    { direct: step('skipped') }, { dns: step('noAddress') }, { direct: step('toString') },
    { direct: { status: 'verified', elapsedMs: 31 } }, { proxies: [] }, { proxies: [null, null] },
    { proxies: [step('verified'), step('resolved')] }, { proxies: [step('verified'), step('skipped')] },
    { proxies: [step('verified'), { status: 'verified', elapsedMs: -1 }] },
  ]) assert.equal(isComparison({ ...result, ...patch }, sent), false);
});

test('missing local DNS skips only DIRECT and retains independently verified proxy evidence', () => {
  for (const status of ['noAddress', 'failed', 'blocked', 'timedOut']) {
    const sample = { ...result, dns: step(status), direct: step('skipped') };
    assert.equal(isComparison(sample, sent), true);
    assert.match(nextCheck(sample), status === 'blocked' ? /policy/ : /local resolution/);
  }
  assert.equal(isComparison({ ...result, proxies: [] }, { ...sent, proxies: [] }), true);
});

test('advice distinguishes direct failure, mixed proxy paths and no verified path without leaking identities', () => {
  const directFailed = { ...result, direct: step('tlsFailed') };
  assert.match(nextCheck(result), /failed proxy paths/);
  assert.match(nextCheck(directFailed), /direct route/);
  assert.match(nextCheck({ ...directFailed, proxies: [] }), /select a proxy/);
  assert.match(nextCheck({ ...directFailed, proxies: [step('refused'), step('unreachable')] }), /another target/);
  assert.match(nextCheck({ ...result, proxies: [] }), /application separately/);
  assert.doesNotMatch(nextCheck(result), /www\.|東京|0000|recovered/i);
});
