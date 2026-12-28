import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import test from 'node:test';
import { recommend } from '../src/features/diagnostics/backup.ts';
import { add, other, snapshot } from './diagnostic-fixture.mjs';

const rank = (history, reference) => recommend(snapshot, history, reference).candidates;
const names = (history, reference) => rank(history, reference).map(c => c.name);

test('only the current TLS passes are eligible, including zero ms, and a reference is never a backup', () => {
  const history = add([], { A: 0, B: 9, C: 'refused' });
  assert.deepEqual(names(history), ['A', 'B']);
  assert.deepEqual(names(history, 'A'), ['B']);
  assert.deepEqual(names(history, 'C'), ['A', 'B']);
  assert.deepEqual(names(history, 'missing'), []);
  assert.match(recommend(snapshot, history, 'B').reason, /also passed/);
  assert.match(recommend(snapshot, history, 'C').reason, /reference failed/);
  assert.deepEqual(names(add(history, { A: 'tlsFailed', C: 'dialFailed' })), []);
  assert.deepEqual(names(add(history, { B: 2 }), 'B'), []);
  assert.deepEqual(names(add(history, {})), []);
});

test('repeated passes outrank one-off passes and previously failing paths, regardless of speed', () => {
  const before = add([], { slow: 155, mixed: 'timedOut' });
  const latest = add(before, { mixed: 4, once: 17, slow: 124 });
  assert.deepEqual(rank(latest), [
    { name: 'slow', passes: 2, checks: 2, medianMs: 139.5, label: 'Repeated passes' },
    { name: 'once', passes: 1, checks: 1, medianMs: 17, label: 'Single check' },
    { name: 'mixed', passes: 1, checks: 2, medianMs: 4, label: 'Mixed history' },
  ]);
  assert.match(recommend(snapshot, add(before, { mixed: 5 })).reason, /Recheck/);
});

test('median and sample count resist single latency outliers and preserve order for exact ties', () => {
  let rows = add([], { Z: 15, A: 15 });
  assert.deepEqual(names(rows), ['Z', 'A']);
  rows = add(rows, { A: 27, Z: 15, B: 6 });
  rows = add(rows, { A: 0, Z: 4999, B: 5 });
  assert.deepEqual(names(rows), ['A', 'Z', 'B']);
  assert.deepEqual(rank(rows).map(c => c.medianMs), [15, 15, 5.5]);
  rows = add(rows, { A: 600, Z: 20 });
  assert.deepEqual(names(rows), ['Z', 'A']);
});

test('same-name paths do not borrow quality from another host, an old round or an absent candidate', () => {
  const previous = add([], { A: 12, B: 'unreachable' });
  const otherResult = add(previous, { B: 4, A: 56 }, { host: other });
  assert.deepEqual(names(otherResult), ['B', 'A']);
  assert.deepEqual(names(add(otherResult, { B: 4, A: 56 })), ['A', 'B']);
  assert.deepEqual(names(add(previous, { B: 4, A: 56 }, { offset: 125001 })), ['B', 'A']);
  assert.deepEqual(names(add(previous, { C: 77 })), ['C']);
  let rows = previous;
  for (let i = 0; i < 8; i++) rows = add(rows, { B: 4, A: 56 });
  assert.deepEqual(names(rows), ['B', 'A']);
});

test('unstable networks, missing rounds and stale controller contexts withhold recommendations', () => {
  const history = add([], { A: 0, B: 91 });
  assert.deepEqual(names([]), []);
  for (const patch of [
    { phase: 'recovering' }, { phase: 'waitingForNetwork' }, { phase: 'degraded' },
    { networkVersion: 8 }, { configVersion: 2 }, { policyVersion: 4 }, { instanceId: randomUUID() },
  ]) assert.deepEqual(recommend({ ...snapshot, ...patch }, history).candidates, []);
});

test('independent proxy passes survive local DNS failures and names are handled as data', () => {
  const history = add([], { ['__proto__']: 10, constructor: 22, None: 'tlsFailed' }, { dns: 'failed' });
  assert.deepEqual(names(history), ['__proto__', 'constructor']);
  assert.deepEqual(names(history, '__proto__'), ['constructor']);
  assert.deepEqual(names(history, 'None'), ['__proto__', 'constructor']);
});
