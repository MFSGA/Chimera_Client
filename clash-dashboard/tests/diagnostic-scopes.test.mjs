import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import test from 'node:test';
import { attributeTarget, recordRound } from '../src/features/diagnostics/attribution.ts';
import { recommend } from '../src/features/diagnostics/backup.ts';
import { comparisonRequest, isComparison, isProbeOptions } from '../src/features/diagnostics/probe.ts';
import { optionsPath, sameScope, validSelection } from '../src/features/diagnostics/probeScope.ts';
import { isDecision, isSmartCatalog } from '../src/features/diagnostics/smart.ts';
import { snapshot, target } from './diagnostic-fixture.mjs';

const selector = { group: 'local group/东京', current: 'front', revision: '2.1.34' };
const chain = { name: 'via group', kind: 'dialer', hops: [selector.group, 'via group'], revision: '1', selector };
const service = { id: 'site', host: 'service.example.com', path: '/ready', allowDirect: false, expectedStatus: '200-204/302' };
const options = { ...snapshot, targets: [target], proxies: ['front','alt'], truncated: false, groups: [selector.group],
  groupsTruncated: false, chains: [chain.name], chainsTruncated: false, services: [service] };
const skip = reason => ({ status: 'skipped', elapsedMs: 0, phase: 'policy', reason });
const ok = { status: 'verified', elapsedMs: 14, phase: 'tls', dialMs: 8, tlsMs: 6 };
const failed = { status: 'tlsFailed', elapsedMs: 55, phase: 'tls' };
const http = (statusCode, status) => ({ ...ok, elapsedMs: 16, phase: 'http',
  http: { status, statusCode, elapsedMs: 2, extra: 'secret' } });
function run(scope, steps, patch = {}, profile = undefined, history = []) {
  const available = { ...options, ...scope, ...(profile && { services: [profile] }) };
  const sent = comparisonRequest(available, profile?.host ?? target, options.proxies, profile?.id);
  const reply = { ...sent, schemaVersion: 1, elapsedMs: 100, startedAtMs: (history[0]?.result.startedAtMs ?? snapshot.capturedAtMs) + 5000,
    dns: { status: 'resolved', elapsedMs: 1 }, direct: scope.chain ? skip('chainOnly') : profile && !profile.allowDirect ? skip('directDisabled') : ok,
    proxies: steps, ...patch };
  const rounds = recordRound(snapshot, history, sent, reply, profile);
  return { sent, reply, rounds };
}

test('catalog rejects unknown scopes, invalid hosts, ambiguous selections and unbounded revisions', () => {
  for (const scoped of [options, { ...options, selector }, { ...options, chain }]) assert.ok(isProbeOptions(scoped, snapshot));
  for (const patch of [
    { selector, chain }, { selector: null }, { groups: [], selector }, { chains: [], chain },
    { selector: { ...selector, current: 'alt' } }, { selector: { ...selector, revision: '1.'.repeat(66) + '1' } },
    { chain: { ...chain, kind: 'custom' } }, { chain: { ...chain, hops: ['front', 'alt'] } },
    { services: [service, service] }, { services: [{ ...service, path: '//other' }] },
    { services: [{ ...service, path: '/?raw' }] }, { services: [{ ...service, host: '127.0.0.1' }] },
    { services: [{ ...service, expectedStatus: '300-200' }] }, { services: [{ ...service, allowDirect: null }] },
  ]) assert.equal(isProbeOptions({ ...options, ...patch }, snapshot), false);
  const parsed = new URL(optionsPath(snapshot.instanceId, 'group/' + selector.group), 'http://localhost');
  assert.equal(parsed.searchParams.get('group'), selector.group);
  assert.equal(parsed.searchParams.get('instanceId'), snapshot.instanceId);
});

test('only a configured profile and the fixed reference can be submitted, with no future fields', () => {
  const request = comparisonRequest({ ...options, chain: { ...chain, private: 'secret', selector: { ...selector, extra: 'secret' } } },
    service.host, options.proxies, service.id);
  assert.deepEqual(request.chain, chain);
  assert.doesNotMatch(JSON.stringify(request), /secret|path|expectedStatus|allowDirect/);
  assert.equal(validSelection({ chain }, ['front']), true);
  for (const names of [[], ['alt'], ['alt','front'], ['front','alt','extra']]) assert.equal(validSelection({ chain }, names), false);
  assert.equal(validSelection({ selector }, ['front']), false);
  const direct = { selector: { ...selector, current: 'DIRECT' } };
  assert.equal(validSelection(direct, ['alt'], service), false);
  assert.equal(validSelection(direct, ['alt']), true);
  assert.throws(() => comparisonRequest(options, target, ['front'], service.id));
  assert.throws(() => comparisonRequest(options, service.host, [], service.id));
  assert.throws(() => comparisonRequest(options, service.host, ['front']));
  assert.throws(() => comparisonRequest(options, service.host, ['front'], 'another'));
});

test('live manual selection overrides a UI reference, invalidates old revisions and excludes DIRECT', () => {
  const { rounds, sent, reply } = run({ selector }, [ok, ok]);
  assert.deepEqual(recommend(snapshot, rounds, 'alt').candidates.map(c => c.name), ['alt']);
  const changed = { selector: { ...selector, revision: '2.1.35' } };
  assert.equal(sameScope(changed, sent), false);
  assert.equal(isComparison({ ...reply, ...changed }, sent), false);
  assert.equal(run(changed, [ok,ok], {}, undefined, rounds).rounds.length, 1);
  assert.equal(run({ selector }, [ok,ok], {}, undefined, rounds).rounds.length, 2);
  assert.equal(run({}, [ok,ok], {}, undefined, rounds).rounds.length, 1);
  assert.equal(isComparison({ ...reply, selector: undefined }, sent), false);
  const direct = run({ selector: { ...selector, current: 'DIRECT' } }, [failed, ok]);
  assert.match(recommend(snapshot, direct.rounds).reason, /also passed/);
});

test('only full chain outcomes qualify an alternative and a second success is required for attribution', () => {
  const success = { diagnosis: 'reached', path: ok };
  const bad = { diagnosis: 'failed', path: failed };
  const noControl = { diagnosis: 'inconclusive', path: failed };
  const { rounds, sent, reply } = run({ chain }, [ok,failed], { chainResults: [bad,success] });
  assert.deepEqual(recommend(snapshot, rounds).candidates.map(c => c.name), ['alt']);
  assert.match(attributeTarget(snapshot, rounds).title, /depends/);
  const onlyFront = run({ chain }, [ok,ok], { chainResults: [success,bad] });
  assert.deepEqual(recommend(snapshot, onlyFront.rounds).candidates, []);
  for (const invalid of [[], [success], [bad,bad], [noControl,success], [null, null]]) {
    assert.equal(isComparison({ ...reply, chainResults: invalid }, sent), false);
  }
  const inconclusive = run({ chain }, [ok,ok], { chainResults: [noControl,noControl] });
  assert.match(attributeTarget(snapshot, inconclusive.rounds).title, /unresolved/);
  assert.equal(isComparison({ ...reply, direct: ok }, sent), false);
});

test('HTTP evidence is bound to the approved profile and never promotes an access or service error', () => {
  for (const [code, title] of [[401,/access/], [403,/access/], [429,/rate/], [500,/server error/], [503,/server error/]]) {
    const current = run({ selector }, [http(204,'matched'), http(code,'unexpected')], {}, service);
    assert.deepEqual(recommend(snapshot, current.rounds).candidates, []);
    assert.match(attributeTarget(snapshot, current.rounds).title, title);
    assert.doesNotMatch(JSON.stringify(current.rounds), /secret/);
    const allowed = run({ selector }, [failed, http(code,'matched')], {}, { ...service, expectedStatus: String(code) });
    assert.deepEqual(recommend(snapshot, allowed.rounds).candidates, []);
  }
  const { rounds, sent, reply } = run({ selector }, [failed,http(302,'matched')], {}, service);
  assert.deepEqual(recommend(snapshot, rounds).candidates.map(c => c.name), ['alt']);
  for (const bad of [{ proxies: [failed,ok] }, { proxies: [failed,http(500,'matched')] }, { direct: ok },
    { serviceId: 'other' }, { proxies: [failed,http(700,'unexpected')] }, { proxies: [failed,http(203,'unexpected')] }]) {
    assert.equal(isComparison({ ...reply, ...bad }, sent, service), false);
  }
  const blocked = run({}, [skip('noPublicAddress'),skip('noPublicAddress')], { dns: {status:'blocked',elapsedMs:0} }, service);
  assert.match(attributeTarget(snapshot, blocked.rounds).title,/No public/);
  assert.deepEqual(recommend(snapshot, blocked.rounds).candidates, []);
});

test('Smart requires a matching controller, group, transport, valid scores and credible selection', () => {
  const id = snapshot.instanceId;
  const list = {schemaVersion: 1, instanceId:id, groups:['smart'], truncated:false};
  assert.equal(isSmartCatalog(list,id), true);
  assert.equal(isSmartCatalog({...list,groups:['..']},id), false);
  assert.equal(isSmartCatalog(list,randomUUID()), false);
  const member = {name:'A',alive:true,eligible:true,nested:false,reason:'tolerance',probeDelayMs:44,
    adjustedDelayMs:42,probePenalty:0,penalty:0,recent:{outcomes:3,failures:1,delaySamples:2,adjustedDialMs:32,penaltyRemainingMs:null}};
  const sample = {schemaVersion:1, instanceId:id, group:'smart', network:'tcp', selected:'A', previous:'A',
    reason:'tolerance', toleranceMs:10, total:1, truncated:false, candidates:[member]};
  assert.equal(isDecision(sample,id,'smart','tcp'), true);
  for (const patch of [{selected:'B'}, {previous:'B'}, {reason:'constructor'}, {network:'udp'}, {group:'other'},
    {truncated:true}, {total:3}, {instanceId:randomUUID()}, {candidates:[null]},
    {candidates:[{...member,eligible:false}]}, {candidates:[{...member,recent:{...member.recent,failures:5}}]}]) {
    assert.equal(isDecision({...sample,...patch},id,'smart','tcp'), false);
  }
});

test('long Smart display names retain their identity without relaxing the active probe limit', async () => {
  const { redactedReport } = await import('../src/features/diagnostics/report.ts');
  const id = snapshot.instanceId;
  for (const prefix of ['a'.repeat(256), '备用'.repeat(48)]) {
    const selected = prefix + '1', other = prefix + '2';
    const member = { name: selected, alive: true, eligible: true, nested: false, reason: 'lowest_score',
      probeDelayMs: null, adjustedDelayMs: null, probePenalty: 0, penalty: 0, recent: null };
    const decision = { schemaVersion: 1, instanceId: id, group: 'smart', network: 'tcp', selected,
      previous: other, reason: 'lowest_score', toleranceMs: 10, total: 2, truncated: false,
      candidates: [member, { ...member, name: other, reason: 'provider_order' }] };
    assert.ok(isDecision(decision, id, 'smart', 'tcp'));
    assert.equal(isDecision({ ...decision, candidates: [member, member] }, id, 'smart', 'tcp'), false);
    assert.equal(isDecision({ ...decision, previous: 'bad\nname' }, id, 'smart', 'tcp'), false);
    assert.ok(!redactedReport(snapshot, [], 'unknown', decision).includes(prefix));
    assert.equal(isProbeOptions({ ...options, proxies: [selected] }, snapshot), false);
    assert.equal(validSelection({}, [selected]), false);
    assert.equal(isSmartCatalog({ schemaVersion: 1, instanceId: id, groups: [selected], truncated: false }, id), false);
  }
});

test('reports omit controller, flow, group, candidate, target, header and provider values', async () => {
  const { redactedReport } = await import('../src/features/diagnostics/report.ts');
  const { rounds, sent } = run({ chain }, [ok,ok], {
    chainResults: [{diagnosis:'reached',path:http(401,'unexpected')}, {diagnosis:'reached',path:http(204,'matched')}],
  }, service);
  // Service checks require HTTP observations for every successful TLS path.
  assert.equal(rounds, undefined);
  const sample = run({ chain }, [http(204,'matched'), http(204,'matched')], {
    chainResults: [{diagnosis:'reached',path:http(401,'unexpected')}, {diagnosis:'reached',path:http(204,'matched')}],
  }, service);
  const forged = 'private-identity';
  const detail = { ...snapshot, flowId: forged, decision: { ...snapshot, flowId: forged,
    outboundKind: forged, failureKind: forged, outcome: forged, pathRecorded:false } };
  const smart = { instanceId:snapshot.instanceId, group:forged, network:'udp', reason:'lowest_score', total:2,
    candidates:[{name:forged,adjustedDelayMs:9, penalty:0}], selected:forged,toleranceMs:0 };
  const report = redactedReport({ ...snapshot, phase: forged, dnsStatus: forged, tunStatus: forged }, sample.rounds, 'unknown', smart, detail);
  for (const secret of [snapshot.instanceId, sent.requestId, sample.sent.requestId, forged, service.host, service.path,
    'secret', selector.group, selector.revision, chain.name, '东京', 'Set-Cookie:']) assert.ok(!report.includes(secret), secret);
  assert.match(report, /HTTP 401 unexpected/);
  assert.match(report, /HTTP 204 matched/);
  assert.match(report, /Unconfirmed/);
  assert.match(report, /New UDP connection/);
  assert.match(report, /Selected event/);
  assert.match(report, /different destinations/);
  assert.match(report, /Suggested standby · Chain 2/);
  assert.match(report, /No route or configuration was changed/);
  const confirmed = redactedReport(snapshot, sample.rounds, 'working');
  assert.match(confirmed, /User reports/);
  const stale = redactedReport({ ...snapshot, configVersion: 800 }, sample.rounds, 'working');
  assert.doesNotMatch(stale, /User reports|HTTP 401/);
});

test('reports identify a standby by its position only for a verified group comparison', async () => {
  const { redactedReport } = await import('../src/features/diagnostics/report.ts');
  const { rounds } = run({ selector }, [failed, ok]);
  const report = redactedReport(snapshot, rounds, 'unknown');
  assert.match(report, /Reference at capture · Proxy 1/);
  assert.match(report, /Suggested standby · Proxy 2 · 1\/1 passed/);
  assert.doesNotMatch(report, /front|alt\b|东京/);
  const unscoped = run({}, [failed, ok]);
  assert.doesNotMatch(redactedReport(snapshot, unscoped.rounds, 'unknown'), /standby|Reference at capture/);
  const unstable = redactedReport({ ...snapshot, phase: 'recovering' }, rounds, 'unknown');
  assert.doesNotMatch(unstable, /Suggested standby/);
  const blocked = run({ selector }, [ok, failed]);
  assert.doesNotMatch(redactedReport(snapshot, blocked.rounds, 'unknown'), /Suggested standby/);
});

test('conflicting service stages stay visible instead of attributing every failure to access', () => {
  for (const other of [429, 503]) {
    const { rounds } = run({ selector }, [http(403,'unexpected'), http(other,'unexpected')], {}, service);
    const finding = attributeTarget(snapshot,rounds);
    assert.equal(finding.level,'Mixed evidence');
    assert.match(finding.title,/different HTTP/i);
    assert.match(finding.evidence.join(' '),new RegExp('403.*' + other));
    assert.doesNotMatch(JSON.stringify(finding),/front|alt|secret|service\.example/);
  }
  const partial = run({ selector }, [http(204,'matched'), http(429,'unexpected')], {}, service);
  assert.equal(attributeTarget(snapshot,partial.rounds).level,'Mixed evidence');
  const same = run({ selector }, [http(429,'unexpected'), http(429,'unexpected')], {}, service);
  assert.equal(attributeTarget(snapshot,same.rounds).level,'Observed');
  const httpError = run({ selector },[http(404,'matched'),http(404,'matched')],{}, { ...service, expectedStatus:'404' });
  assert.doesNotMatch(attributeTarget(snapshot,httpError.rounds).title,/All tested paths/);
});

test('service history compares the same path on the same profile and keeps the latest result', () => {
  const good = http(204,'matched'), rate = http(429,'unexpected');
  const first = run({ selector },[good,rate],{},service);
  const next = run({ selector },[rate,good],{},service,first.rounds);
  const finding = attributeTarget(snapshot,next.rounds);
  assert.match(finding.title,/rate/);
  assert.match(finding.evidence.join(' '),/previously passed/);
  assert.match(finding.evidence.join(' '),/now passed/);
  const repeat = run({ selector },[rate,good],{},service,next.rounds);
  assert.doesNotMatch(attributeTarget(snapshot,repeat.rounds).evidence.join(' '),/previously passed|now passed/);
  const other = run({ selector },[rate,good],{},{...service,id:'another'},first.rounds);
  assert.doesNotMatch(attributeTarget(snapshot,other.rounds).evidence.join(' '),/previously passed|now passed/);
  const chainRound = run({ chain },[good,rate],{ chainResults: [
    { diagnosis:'reached', path:rate },{ diagnosis:'reached', path:good },
  ] },service);
  const fronts = run({ chain },[rate,good],{ chainResults: [
    { diagnosis:'reached', path:rate },{ diagnosis:'reached', path:good },
  ] },service,chainRound.rounds);
  assert.doesNotMatch(attributeTarget(snapshot,fronts.rounds).evidence.join(' '),/previously passed|now passed/);
});
