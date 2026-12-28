import type { FlowRecord } from '@/hooks/useFlows';

// Only these categories may enter the preview. Never echo controller keys.
const endLabels = new Map([
  ['completed', 'completion'],
  ['inboundClosed', 'inbound closure'],
  ['outboundClosed', 'outbound closure'],
  ['idleTimeout', 'idle timeout'],
  ['networkChanged', 'network change'],
  ['outboundChanged', 'outbound change'],
  ['ioError', 'I/O error'],
  ['controllerRequested', 'controller request'],
]);

function isCount(n: number) {
  return Number.isSafeInteger(n) && n >= 0;
}

function describeVolume({ bytesTotal, uploadTotal, downloadTotal }: FlowRecord) {
  if (![bytesTotal, uploadTotal, downloadTotal].every(isCount) || uploadTotal + downloadTotal !== bytesTotal) {
    return 'Cumulative volume is unknown.';
  }
  if (bytesTotal === 0) return 'No bytes were recorded.';
  const band = bytesTotal < 1024 ** 2 ? 'below 1 MiB'
    : bytesTotal < 1024 ** 3 ? 'at least 1 MiB and below 1 GiB' : 'at least 1 GiB';
  const direction = uploadTotal === downloadTotal ? 'Uploads equal downloads.'
    : uploadTotal > downloadTotal ? 'Uploads exceed downloads.' : 'Downloads exceed uploads.';
  return `Cumulative volume is ${band}. ${direction}`;
}

function describeClosures({ activeCount, closedCount, connCount, endReasons }: FlowRecord, includeClosed: boolean) {
  if (!includeClosed) {
    return { fact: 'Closed connections were excluded.', hint: 'Enable Include closed to inspect recent endings.' };
  }
  const unavailable = { fact: 'End reasons are unavailable.', hint: 'Check individual connection records for more evidence.' };
  if (![activeCount, closedCount, connCount].every(isCount) || activeCount + closedCount !== connCount) return unavailable;
  if (!closedCount) {
    return { fact: 'No closed connections appear in this group.', hint: 'Check Connections for the current route of an active connection.' };
  }
  if (!endReasons || typeof endReasons !== 'object' || Array.isArray(endReasons)) return unavailable;
  const counts = Object.values(endReasons);
  if (!counts.every(isCount) || counts.reduce((sum, count) => sum + count, 0) > closedCount) return unavailable;
  let known = 0;
  const labels = [];
  for (const [key, label] of endLabels) {
    if (Object.hasOwn(endReasons, key) && endReasons[key] > 0) {
      known += endReasons[key];
      labels.push(label);
    }
  }
  if (known < closedCount) labels.push('unknown');

  let hint = 'Check a single connection before attributing a cause to any interruption.';
  if (endReasons.networkChanged) hint = 'Compare the interruption time with recent network changes.';
  else if (endReasons.outboundChanged) hint = 'Check whether the selected outbound changed at the same time.';
  else if (endReasons.ioError) hint = 'Check for transport errors around the time of the interruption.';
  else if (endReasons.idleTimeout) hint = 'Check whether the application was idle before the interruption.';
  return { fact: `End categories include ${labels.join(', ')}.`, hint };
}

export function summarizeFlow(record: FlowRecord, includeClosed: boolean) {
  const { fact, hint } = describeClosures(record, includeClosed);
  const prompt = [
    'Explain this Chimera traffic group and suggest one read-only check.',
    '',
    `${describeVolume(record)} ${fact}`,
    'These group totals cannot establish current speed or the cause of an individual connection ending.',
  ].join('\n');
  return { prompt, hint };
}
