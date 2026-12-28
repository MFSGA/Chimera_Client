import assert from 'node:assert/strict';
import test from 'node:test';
import { buildSankeyData, flowMapLayout } from '../src/features/flows/flowModel.ts';
import { summarizeFlow } from '../src/features/flows/flowSummary.ts';

const group = {
  dstHost: 'sample.invalid', dstPort: 443, protocol: 'tcp', rule: 'MATCH',
  srcIps: ['192.0.2.1', '192.0.2.2'], uploadTotal: 3, downloadTotal: 8, bytesTotal: 11,
  connCount: 3, activeCount: 1, closedCount: 2, endReasons: { completed: 1, ioError: 1 },
};

test('a multi-source group contributes its original totals exactly once', () => {
  const data = buildSankeyData([group]);
  assert.equal(data.links.length, 1);
  const [link] = data.links;
  assert.equal(link.source, 'src:Multiple sources');
  assert.deepEqual([link.value, link.uploadTotal, link.downloadTotal, link.connCount], [11, 3, 8, 3]);
  assert.doesNotMatch(JSON.stringify(data), /192\.0\.2/);
  assert.deepEqual(buildSankeyData([{ ...group, srcIps: [...group.srcIps].reverse() }]), data);
});

test('one host can have different ports, protocols and source evidence', () => {
  const { links } = buildSankeyData([
    group, { ...group, dstPort: 8443 }, { ...group, protocol: 'udp', srcIps: ['192.0.2.1'] },
    { ...group, dstPort: 80, srcIps: [] },
  ]);
  assert.deepEqual(links.map(l => [l.source, l.dstPort, l.protocol]), [
    ['src:Multiple sources', 443, 'tcp'], ['src:Multiple sources', 8443, 'tcp'],
    ['src:192.0.2.1', 443, 'udp'], ['src:Unknown source', 80, 'tcp'],
  ]);
  assert.equal(links.reduce((n, l) => n + l.value, 0), 44);
  assert.equal(links.reduce((n, l) => n + l.connCount, 0), 12);
});

test('many single sources stay compact while mixed and unknown groups stay distinct', () => {
  const singles = Array.from({ length: 6 }, (_, i) => ({
    ...group, srcIps: ['192.0.2.' + (i + 1)], dstPort: 8000 + i,
  }));
  const { links } = buildSankeyData([...singles, group, { ...group, dstPort: 80, srcIps: [] }]);
  assert.equal(links.filter(l => l.source === 'src:Single sources').length, 6);
  assert.equal(links.filter(l => l.source === 'src:Multiple sources').length, 1);
  assert.equal(links.filter(l => l.source === 'src:Unknown source').length, 1);
  assert.equal(links.reduce((n, l) => n + l.value, 0), 88);
});

test('zero bytes and inconsistent totals do not create traffic in the map', () => {
  const zero = { ...group, uploadTotal: 0, downloadTotal: 0, bytesTotal: 0 };
  for (const sample of [zero, { ...group, bytesTotal: 42 }, { ...group, connCount: 1.5 },
    { ...group, uploadTotal: -2, bytesTotal: 6 }, { ...group, bytesTotal: Infinity }]) {
    assert.deepEqual(buildSankeyData([sample]), { nodes: [], links: [] });
  }
  assert.match(summarizeFlow(zero, true).prompt, /No bytes/);
});

test('top 15 counts destination groups and preserves the original table order', () => {
  const records = Array.from({ length: 17 }, (_, i) => ({
    ...group, dstPort: 8000 + i, uploadTotal: i, bytesTotal: i + 8,
  }));
  const { links } = buildSankeyData(records);
  assert.equal(links.length, 15);
  assert.deepEqual(links.map(l => l.value), Array.from({ length: 15 }, (_, i) => 24 - i));
  assert.equal(records[0].dstPort, 8000);
});

test('narrow charts leave positive space between source and destination nodes', () => {
  // 320px and 390px viewports with the dashboard padding removed.
  for (const width of [272, 342, 1202]) {
    const { nodeThickness, margin } = flowMapLayout(width);
    assert.ok(width - margin.left - margin.right - 2 * nodeThickness >= 48);
    assert.equal(margin.left, margin.right);
  }
  assert.equal(flowMapLayout(1202).margin.left, 140);
});

test('AI preview states the limit without assigning totals or endings to a source', () => {
  const { prompt, hint } = summarizeFlow(group, true);
  assert.match(prompt, /multiple sources/i);
  assert.match(prompt, /per-source/i);
  assert.doesNotMatch(prompt, /sample\.invalid|192\.0\.2|443|1\.5/);
  assert.match(hint, /exact flow ID/i);
  for (const srcIps of [[], ['192.0.2.1']]) {
    assert.doesNotMatch(summarizeFlow({ ...group, srcIps }, true).prompt, /multiple sources/i);
  }
});
