import type { FlowRecord } from '@/hooks/useFlows';
import { hasFlowVolume } from './flowModel.ts';

// Only these categories may enter the preview. Never echo controller keys.
const endCategories = [
  { key: 'completed', label: 'completion' },
  { key: 'inboundClosed', label: 'inbound closure' },
  { key: 'outboundClosed', label: 'outbound closure' },
  { key: 'idleTimeout', label: 'idle timeout', hint: 'Check whether the application was idle before the interruption.' },
  { key: 'networkChanged', label: 'network change', hint: 'Compare the interruption time with recent network changes.' },
  { key: 'outboundChanged', label: 'outbound change', hint: 'Check whether the selected outbound changed at the same time.' },
  { key: 'ioError', label: 'I/O error', hint: 'Check for transport errors around the time of the interruption.' },
  { key: 'controllerRequested', label: 'controller request' },
];

interface Ending { label: string; count: number }

interface ClosureSummary {
  fact: string;
  hint: string;
  group?: {
    activeCount: number;
    closedCount: number;
    endings: Ending[] | null;
  };
}

function isCount(n: number) {
  return Number.isSafeInteger(n) && n >= 0;
}

function describeVolume(record: FlowRecord) {
  if (!hasFlowVolume(record)) return 'Cumulative volume is unknown.';
  const { bytesTotal, uploadTotal, downloadTotal } = record;
  if (bytesTotal === 0) return 'No bytes were recorded.';
  const band = bytesTotal < 1024 ** 2 ? 'below 1 MiB'
    : bytesTotal < 1024 ** 3 ? 'at least 1 MiB and below 1 GiB' : 'at least 1 GiB';
  const direction = uploadTotal === downloadTotal ? 'Uploads equal downloads.'
    : uploadTotal > downloadTotal ? 'Uploads exceed downloads.' : 'Downloads exceed uploads.';
  return `Cumulative volume is ${band}. ${direction}`;
}

function describeClosures({ activeCount, closedCount, connCount, endReasons }: FlowRecord, includeClosed: boolean): ClosureSummary {
  if (!includeClosed) {
    return { fact: 'Closed connections were excluded.', hint: 'Enable Include closed to inspect recent endings.' };
  }
  const unavailable = { fact: 'End reasons are unavailable.', hint: 'Check individual connection records for more evidence.' };
  if (![activeCount, closedCount, connCount].every(isCount) || activeCount + closedCount !== connCount) return unavailable;

  // The controller omits an empty histogram. Check even zero-closure groups for contradictions.
  const reasons = endReasons === undefined && closedCount === 0 ? {} : endReasons;
  const missing = { ...unavailable, group: { activeCount, closedCount, endings: null } };
  if (!reasons || typeof reasons !== 'object' || Array.isArray(reasons)) return missing;
  let remaining = closedCount;
  for (const key in reasons) {
    if (!Object.hasOwn(reasons, key)) continue;
    const count = reasons[key];
    if (!isCount(count) || count > remaining) return missing;
    remaining -= count;
  }

  const endings: Ending[] = [];
  const group = { activeCount, closedCount, endings };
  if (!closedCount) {
    return { group, fact: 'No closed connections appear in this group.', hint: 'Check Connections for the current route of an active connection.' };
  }

  let unknown = closedCount;
  let hint = 'Check the exact flow ID before attributing a cause to an individual interruption.';
  for (const category of endCategories) {
    if (!Object.hasOwn(reasons, category.key)) continue;
    const count = reasons[category.key];
    if (!count) continue;
    unknown -= count;
    endings.push({ label: category.label, count });
    if (count === closedCount && category.hint) hint = category.hint;
  }
  // Unrecognized and unreported reasons share one bucket. IDs have no positional relation to it.
  if (unknown) endings.push({ label: 'unknown', count: unknown });
  return { group, fact: `End categories include ${endings.map(item => item.label).join(', ')}.`, hint };
}

export function summarizeFlow(record: FlowRecord, includeClosed: boolean) {
  const { fact, hint, group } = describeClosures(record, includeClosed);
  const prompt = [
    'Explain this Chimera traffic group and suggest one read-only check.',
    '',
    `${describeVolume(record)} ${fact}`,
    ...(record.srcIps?.length > 1
      ? ['This group has multiple sources. Per-source traffic and connection counts are unknown.'] : []),
    'These group totals cannot establish current speed or the cause of an individual connection ending.',
  ].join('\n');
  return { prompt, hint, group };
}
