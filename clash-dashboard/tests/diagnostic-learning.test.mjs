import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import test from 'node:test';
import { attributeSnapshot } from '../src/features/diagnostics/attribution.ts';
import { diagnose, isFlowDetail } from '../src/features/diagnostics/diagnose.ts';
import { isOverview, timeline } from '../src/features/diagnostics/overview.ts';
import { redactedReport } from '../src/features/diagnostics/report.ts';
import * as smart from '../src/features/diagnostics/smart.ts';
import { add, snapshot } from './diagnostic-fixture.mjs';
import { recommend } from '../src/features/diagnostics/backup.ts';

const { instanceId, configVersion, policyVersion, networkVersion, capturedAtMs: recordedAtMs } = snapshot;
const flowId = randomUUID();
const event = { flowId, outcome: 'dialFailed', recordedAtMs, cause: 'proxyServer', current: true };
const related = { attempts: 3, sameCause: 2, laterOpened: true };
const attribution = { cause: event.cause, certainty: 'observed', current: true, related };
const scores = {
  probePosition: 1, scorePosition: 2, probePenalty: 0, probeLeaderPenalty: 4,
  probeDelayMs: null, probeLeaderDelayMs: null, scoreDelayMs: 20,
  penalty: 0, adjustedDelayMs: 20, toleranceMs: 0,
};
const explanation = { basis: 'learnedPenalty', position: 2, total: 2, network: 'tcp', scope: 'domain', scores };
const decision = {
  flowId, configVersion, networkVersion, policyVersion, recordedAtMs, outcome: event.outcome,
  pathRecorded: false, outboundKind: 'named', failureKind: 'unknown',
  smart: { ...explanation, basis: 'providerOrder', position: 1, scores: {
    ...scores, scorePosition: 1, probeLeaderPenalty: 0, adjustedDelayMs: null, scoreDelayMs: null,
  } },
};
const detail = { ...snapshot, flowId, lifecycle: null, decision, attribution };
const read = d => isFlowDetail(d,flowId,instanceId);
const member = { position: 2, name: 'hidden-name', alive: true, eligible: true, nested: false, reason: 'lowest_score',
  probeDelayMs: null, adjustedDelayMs: 20, probePenalty: 0, penalty: 0, recent: null };
const preview = { schemaVersion: 1, instanceId, group: 'hidden-group', scope: 'domain', network: 'tcp', selected: member.name,
  previous: null, reason: 'lowest_score', toleranceMs: 0, total: 2, truncated: false, explanation,
  candidates: [member, { ...member, position: 1, name: 'other-name', reason: 'higher_penalty', adjustedDelayMs: null, penalty: 4 }] };
const predicts = (d, scope = 'domain') => smart.isDecision(d,instanceId,preview.group,'tcp',scope);

test('a target preview must prove its scope, ordinal mapping and agreement with the selected score', () => {
  assert.ok(predicts(preview));
  assert.equal(predicts(preview,'group'),false);
  assert.equal(predicts(preview,'ip'),false);
  const legacy = { ...preview, scope: undefined, explanation: undefined, candidates: preview.candidates.map(c => ({ ...c, position: undefined })) };
  assert.ok(predicts(legacy,'group'));
  assert.equal(predicts(legacy),false);
  for (const patch of [{ explanation: null }, { explanation: { ...explanation, position: 1 } },
    { explanation: { ...explanation, scope: 'ip' } }, { explanation: { ...explanation, total: 3 } },
    { explanation: { ...explanation, scores: { ...scores, adjustedDelayMs: 19 } } },
    { candidates: [member, { ...preview.candidates[1], position: 2 }] },
    { candidates: [member, { ...preview.candidates[1], penalty: 0 }] }]) {
    assert.equal(predicts({ ...preview, ...patch }),false);
  }
  assert.ok(predicts({ ...preview, selected: null, explanation: null, reason: 'no_candidates', candidates: [], total: 0 }));
});

test('only a domain or literal IP and a valid destination port enter a Smart target request', () => {
  assert.deepEqual(smart.previewTarget('Example.ORG.', '443'), { host: 'example.org', scope: 'domain', port: 443 });
  for (const input of ['127.0.0.1','2001:db8::1','::ffff:192.0.2.1']) {
    assert.equal(smart.previewTarget(input,'53')?.scope,'ip');
  }
  for (const input of ['https://example.org','x?token=test','user:x@host','x\ny','example.org/path','_.',
    '', 'x:999', '[::1]:53', '127.1', '999.0.0.1', 'a..b', 'a'.repeat(64)+'.org','::1%en0','1:2:3']) {
    assert.equal(smart.previewTarget(input,'443'),undefined,input);
  }
  for (const port of ['-1', '0','1.5', '65536', '1e2',' ']) assert.equal(smart.previewTarget('test.example',port),undefined);
});

test('a recorded choice and a new prediction retain independent ordinals in the report', () => {
  assert.ok(read(detail));
  const d = diagnose(detail);
  assert.match(d.title,/proxy.*failure/i);
  assert.match(d.prompt,/Smart.*#1 of 2.*provider order/i);
  assert.match(d.prompt,/2 of 3 comparable/i);
  assert.match(d.prompt,/later.*opened/i);
  assert.match(d.prompt,/unverified/i);
  assert.doesNotMatch(d.prompt,/specific cause is unverified|recovered|restored/i);
  assert.match(d.hint,/later/i);
  const text = redactedReport(snapshot,[],'unknown',preview,detail);
  assert.match(text,/Selected event[\s\S]*Smart.*#1 of 2[\s\S]*Smart preview[\s\S]*#2 of 2/);
  assert.match(text,/penalty.*0.*4/i);
  assert.equal(text.split('## Next check\n')[1],d.hint);
  for (const omitted of [instanceId,flowId,preview.group,member.name,'other-name']) assert.ok(!text.includes(omitted));
});

test('unknown or contradictory attribution cannot cross the diagnosis boundary', () => {
  const privateValue = 'hidden-identifier';
  for (const patch of [{ current: false }, { cause: 'constructor' }, { cause: 'opened' },
    { certainty: 'limited' }, { cause: 'conflict', certainty: 'conflict' }, { cause: privateValue },
    { related: null }, { related: { ...related, attempts: 257 } }, { related: { ...related, sameCause: 0 } },
    { related: { ...related, sameCause: 4 } }, { related: { ...related, attempts: 2 } },
    { related: { ...related, laterOpened: 'yes' } }]) {
    assert.equal(read({ ...detail, attribution: { ...attribution, ...patch } }),false);
  }
  for (const patch of [{ basis: 'association' }, { basis: 'udpEligibility' }, { basis: privateValue },
    { scope: 'host' }, { scores: null }, { position: 0 }, { scores: { ...scores, probePosition: 3 } },
    { scores: { ...scores, probePosition: privateValue } }, { scores: { ...scores, penalty: -1 } }]) {
    assert.equal(read({ ...detail, decision: { ...decision, smart: { ...explanation, ...patch } } }),false);
  }
  const forged = { ...detail, attribution: { ...attribution, cause: privateValue, related: { ...related, attempts: privateValue } },
    decision: { ...decision, smart: { ...explanation, position: privateValue } } };
  const report = redactedReport(snapshot,[],'unknown',{ ...preview, explanation: forged.decision.smart },forged);
  assert.ok(!report.includes(privateValue));
});

test('typed failures have specific read-only checks and retain version and evidence limits', () => {
  for (const [cause, title, hint] of [
    ['dnsTimeout', /DNS.*timed out/i, /resol/i], ['targetRefused', /refus/i, /port/i],
    ['proxyPolicy', /policy/i, /polic/i], ['proxyAuthentication', /auth/i, /credential/i],
    ['localResources', /resource/i, /limit/i], ['tlsCertificate', /certificate/i, /clock/i],
  ]) {
    const input = { ...detail, attribution: { cause, current: true, certainty: 'observed' } };
    assert.ok(read(input),cause);
    const result = diagnose(input);
    assert.match(result.title,title);
    assert.match(result.hint,hint);
  }
  const limited = { ...detail, attribution: { cause: 'proxyEndpoint', current: true, certainty: 'limited' } };
  assert.ok(read(limited));
  assert.match(diagnose(limited).prompt,/unknown|unverified|uncertain/);
  const stale = { ...limited, networkVersion: 55, attribution: { ...limited.attribution, current: false } };
  assert.ok(read(stale));
  assert.match(diagnose(stale).hint,/more recent/);
  assert.equal(read({ ...stale, attribution: { ...stale.attribution, related } }),false);
  assert.ok(read({ ...detail, attribution: undefined, decision: { ...decision, smart: undefined } }));
});

test('UDP association reuse, lifecycle-only and conflicting records are distinct from a new ranking', () => {
  const lifecycle = { id: flowId, state: 'closed', protocol: 'udp', startedAt: '2026-04-20T12:30:00Z',
    closedAt: '2026-04-20T12:31:00Z', upload: 9, download: 0, endReason: 'ioError' };
  const trace = { basis: 'association', network: 'udp', scope: 'group', position: 3, total: 3 };
  const closed = { ...detail, lifecycle, decision: { ...decision, outcome: 'connected', smart: trace },
    attribution: { cause: 'transferError', certainty: 'limited', current: true } };
  assert.ok(read(closed));
  assert.match(diagnose(closed).prompt,/UDP.*association.*#3|#3.*association/i);
  assert.equal(read({ ...closed, lifecycle: { ...lifecycle, protocol: 'tcp' } }),false);
  assert.ok(read({ ...closed, decision: null, attribution: { ...closed.attribution, current: null } }));
  assert.equal(read({ ...closed, decision: null }),false);
  const conflict = { ...detail, decision: { ...decision, smart: undefined }, lifecycle,
    attribution: { cause: 'conflict', certainty: 'conflict', current: true } };
  assert.ok(read(conflict));
  assert.match(diagnose(conflict).title,/conflict/i);
});

test('old attempts remain marked on the timeline without diagnosing a current outage', () => {
  const stale = { ...event, current: false };
  const before = { ...snapshot, attempts: [stale] };
  assert.ok(isOverview(before));
  assert.match(timeline(before)[0].label,/earlier/i);
  assert.deepEqual(attributeSnapshot(before),attributeSnapshot(snapshot));
  for (const patch of [{ cause: 'constructor' }, { current: null }, { cause: 'opened' }, { current: undefined }]) {
    assert.equal(isOverview({ ...snapshot, attempts: [{ ...event, ...patch }] }),false);
  }
  const now = { ...snapshot, attempts: [event,event,{ ...event, flowId: randomUUID() }] };
  assert.match(timeline(now)[0].label,/proxy.*failure/i);
  assert.match(attributeSnapshot(now).title,/proxy.*failure/i);
  assert.match(attributeSnapshot(now).evidence.join(' '),/2 flows/);
  const mixed = attributeSnapshot({ ...now, dnsStatus:'degraded' });
  assert.equal(mixed.level,'Mixed evidence');
  assert.match(mixed.evidence.join(' '),/DNS/);
  assert.match(mixed.evidence.join(' '),/proxy/i);
});

test('slow setup, repeated failures and the combination have distinct, verified explanations', () => {
  for (const [source,label] of [['slowDial',/slow setup/i],['failures',/repeated failures/i],['both',/slow setup.*failures/i]]) {
    const s = { ...scores, probeLeaderPenaltySource: source,
      probeLeaderPenalty: source === 'slowDial' ? 1 : 4, probeLeaderDelayMs: source === 'failures' ? null : 450 };
    const trace = { ...explanation,scores:s };
    const leader = { ...preview.candidates[1],penalty:s.probeLeaderPenalty,penaltySource:source,adjustedDelayMs:s.probeLeaderDelayMs };
    const next = { ...preview,explanation:trace,candidates:[member,leader] };
    assert.ok(predicts(next));
    assert.match(smart.choiceText(trace),/penalty for #1/);
    assert.match(smart.choiceText(trace),label);
    assert.equal(predicts({ ...next,candidates:[member,{ ...leader,penaltySource:'private' }] }),false);
    assert.equal(predicts({ ...next,explanation:{ ...trace,scores:{ ...s,probeLeaderPenaltySource:'private' } } }),false);
  }
});

test('a recorded transfer failure, idle expiry and a manual close lead to different advice', () => {
  const lifecycle = { id:flowId,state:'closed',protocol:'tcp',startedAt:'2026-04-20T12:30:00Z',
    closedAt:'2026-04-20T12:31:00Z',upload:512,download:712 };
  for (const [endReason,cause,label,check] of [
    ['ioError','transferError',/transfer|I\/O/i,/last|direction/i],
    ['idleTimeout','idleTimeout',/idle/i,/idle/i],
    ['controllerRequested','controllerClosed',/controller/i,/controller/i],
    ['outboundChanged','outboundChanged',/outbound/i,/selection/i],
  ]) {
    const d = { ...detail, lifecycle:{...lifecycle,endReason},decision:{...decision,outcome:'connected'},
      attribution:{cause,current:true,certainty:cause === 'transferError' ? 'limited' : 'observed'} };
    assert.ok(read(d));
    const result = diagnose(d);
    assert.match(result.title,label);
    assert.match(result.hint,check);
    assert.doesNotMatch(result.prompt,/node failed|dial failed/i);
    if (cause === 'transferError') assert.match(result.prompt,/side|endpoint/);
  }
});

test('the report drops invalid numbers, unknown score keys and contradictory target evidence', () => {
  const text = 'private.example';
  for (const patch of [{ total:text },{ toleranceMs:text },{ reason:text },{ reason:'constructor' },
    { explanation:{...explanation,position:1} },
    { explanation:undefined, candidates:[{ ...member,penalty:text }] },
    { explanation:undefined, candidates:[{ ...member,adjustedDelayMs:text }] }]) {
    const result = redactedReport(snapshot,[],'unknown',{ ...preview,...patch });
    assert.doesNotMatch(result,/private\.example|native code|## Smart preview/);
  }
  const wrong = { ...detail, decision: { ...decision, outcome:'pathPlanningFailed', failureKind:'outboundNotFound', smart:undefined },
    attribution:{ cause:'interfaceUnavailable', certainty:'observed',current:true } };
  assert.equal(read(wrong),false);
  assert.ok(read({ ...wrong, attribution:{ ...wrong.attribution,cause:'outboundMissing' } }));
});

test('probe and adjusted ranks in truncated lists retain their original one-based positions', () => {
  const extra = Array.from({length:126},(_,i)=>({ ...member,position:i+3,name:'extra-'+i,reason:'delay',adjustedDelayMs:30 }));
  const trace = { ...explanation,total:200,position:199,scores:{ ...scores,probePosition:198,scorePosition:199 } };
  const truncated = { ...preview,total:200,truncated:true,explanation:trace,candidates:[
    { ...member,position:199 },{ ...preview.candidates[1],position:198 },...extra] };
  assert.ok(predicts(truncated));
  assert.equal(predicts({ ...truncated,explanation:{ ...trace,position:201 } }),false);
  const offscreen = { ...trace,scores:{...trace.scores,probePosition:188} };
  assert.ok(predicts({ ...truncated,explanation:offscreen }));
});

test('generation zero observations cannot support a stable diagnosis or standby recommendation', () => {
  const first = { ...snapshot, phase:'observing', networkVersion:0, attempts:[event] };
  const rounds = add([],{ first:22,second:9 });
  const initializing = rounds.map(r => ({ ...r,result:{ ...r.result,networkVersion:0 } }));
  assert.equal(attributeSnapshot(first).level,'Uncertain');
  assert.deepEqual(recommend(first,initializing,'first').candidates,[]);
  assert.ok(recommend(snapshot,rounds,'first').candidates.length);
});

test('closure evidence is scoped to the retained decision and mixed DNS and I/O stay distinct', () => {
  const io = { flowId, endReason: 'ioError', closedAtMs: recordedAtMs };
  const make = current => ({ ...snapshot, closures: [{ ...io, current }] });
  for (const current of [false,null]) {
    const old = make(current);
    assert.ok(isOverview(old));
    assert.deepEqual(attributeSnapshot(old),attributeSnapshot(snapshot));
    assert.match(timeline(old)[0].label,current === false ? /earlier/i : /version unknown/i);
  }
  assert.equal(isOverview(make('false')),false);
  assert.ok(isOverview(make(true)));
  assert.match(attributeSnapshot(make(true)).title,/I\/O/);
  const mixed = attributeSnapshot({ ...make(true), dnsStatus:'degraded' });
  assert.equal(mixed.level,'Mixed evidence');
  assert.match(mixed.evidence.join(' '),/DNS/);
  assert.match(mixed.evidence.join(' '),/I\/O/);
  const legacy = { ...snapshot, closures:[io] };
  assert.ok(isOverview(legacy));
  assert.equal(timeline(legacy)[0].label,'I/O error');
});

test('a successful open spanning versions is historical even when completion matches the snapshot', () => {
  for (const key of ['policyVersionAtStart','networkVersionAtStart']) {
    const record = { ...decision, outcome: 'connected', [key]: 0 };
    const historical = { ...detail, decision:record, attribution:{ cause:'opened', certainty:'observed', current:false } };
    assert.ok(read(historical));
    assert.match(diagnose(historical).prompt,/changed during the attempt/i);
    assert.match(diagnose(historical).prompt,/cannot establish the current path/i);
    assert.equal(read({ ...historical, attribution:{ ...historical.attribution,current:true } }),false);
    assert.equal(read({ ...historical, decision:{ ...record,[key]:'private' } }),false);
    assert.equal(read({ ...historical, decision:{ ...record,[key]:-1 } }),false);
    const misleading = { ...detail, decision:{ ...decision, [key]: 0 } };
    assert.equal(read(misleading),false);
  }
});

test('Smart memory accepts only consistent, bounded evidence and reports fixed labels', () => {
  const learning = { environment: 'identified', primaryInterfaceKind: 'wifi', persistence: 'enabled' };
  const recent = { outcomes: 6, failures: 0, delaySamples: 6, adjustedDialMs: 20, penaltyRemainingMs: null,
    restoredFrom: 'cache', restoredOutcomes: 3, restoredDelaySamples: 3 };
  const saved = { ...preview, learning, candidates: [{ ...member, recent }, preview.candidates[1]] };
  const report = d => redactedReport(snapshot, [], 'unknown', d);
  assert.ok(predicts(saved));
  assert.ok(predicts(preview));
  assert.match(smart.learningText(learning), /Wi-Fi/);
  assert.match(smart.restoredText(recent), /From cache.*3 outcomes.*3 delay samples/);
  const text = report({ ...saved, learning: { ...learning, networkKey: 'private-fingerprint' } });
  assert.match(text, /History cache on/);
  assert.match(text, /1 member with cached samples/);
  assert.doesNotMatch(text, /private-fingerprint|hidden-name|other-name|hidden-group/);
  const back = { ...recent, restoredFrom: 'networkReturn', restoredOutcomes: 0, restoredDelaySamples: 2 };
  const rejoined = { ...saved, learning: { ...learning, persistence: 'disabled' },
    candidates: [{ ...member, recent: back }, preview.candidates[1]] };
  assert.ok(predicts(rejoined));
  assert.match(smart.restoredText(back), /Same network.*2 delay samples/);
  assert.match(report(rejoined), /History cache off/);
  const temporary = { environment: 'temporary', primaryInterfaceKind: 'unknown', persistence: 'memoryOnly' };
  assert.ok(predicts({ ...preview, learning: temporary }));
  assert.match(smart.learningText(temporary), /Temporary history/);
  for (const persistence of ['retryPending','unavailable']) {
    assert.ok(predicts({ ...preview, learning: { ...learning, persistence } }));
  }
  for (const patch of [null, temporary, { ...learning, persistence: 'disabled' }, { ...learning, persistence: 'unavailable' },
    { ...learning, primaryInterfaceKind: 'private-fingerprint' }, { ...learning, persistence: '__proto__' },
    { ...learning, environment: 'private-fingerprint' }, { ...learning, persistence: 'memoryOnly' }]) {
    const invalid = { ...saved, learning: patch };
    assert.equal(predicts(invalid), false);
    assert.doesNotMatch(report(invalid), /Smart preview|private-fingerprint/);
  }
  for (const patch of [{ restoredFrom: 'private-fingerprint' }, { restoredFrom: undefined }, { restoredOutcomes: 7 },
    { restoredDelaySamples: 7 }, { restoredOutcomes: -1 }, { restoredDelaySamples: 0, restoredOutcomes: 0 },
    { restoredOutcomes: 11, outcomes: 11 }, { restoredDelaySamples: undefined }]) {
    const invalid = { ...saved, candidates: [{ ...member, recent: { ...recent, ...patch } }, preview.candidates[1]] };
    assert.equal(predicts(invalid), false);
    assert.doesNotMatch(report(invalid), /Smart preview|private-fingerprint/);
  }
});
