import { useEffect, useRef, useState } from 'react';
import { Network, RefreshCw, X } from 'lucide-react';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { ApiError, captureApiSettings, request, type ApiSettingsSnapshot } from '@/lib/api/client';
import { sameRuntime, type Overview } from './overview';
import { readOverview } from './read';
import { candidateText, decisionText, isDecision, isSmartCatalog, type SmartCatalog, type SmartDecision, type Transport } from './smart';

const ms = (value: number | null) => value === null ? '—' : value + ' ms';

function Decision({ data }: { data: SmartDecision }) {
  return <div className="min-w-0 space-y-3" role="status">
    <div className="flex flex-wrap items-center gap-3 rounded-xl bg-[#0071e3]/[0.06] p-3">
      <Badge variant={data.selected ? 'blue' : 'amber'}>{data.network.toUpperCase()}</Badge>
      <div className="min-w-0 flex-1">
        <bdi className="block break-all font-semibold text-(--color-text-primary)">{data.selected ?? 'No eligible member'}</bdi>
        <p className="text-xs">{decisionText(data)} · {data.toleranceMs} ms tolerance</p>
      </div>
      <div className="min-w-0 text-xs">Previous choice <bdi className="break-all font-medium text-(--color-text-primary)">{data.previous ?? 'None yet'}</bdi></div>
    </div>
    <div className="max-h-80 divide-y divide-(--color-separator) overflow-y-auto">
      {data.candidates.map(c => <div key={c.name} className="grid items-start gap-2 py-2.5 sm:grid-cols-[minmax(0,1.1fr)_minmax(0,1fr)_minmax(0,1fr)]">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-1.5">
            <bdi className="break-all font-semibold text-(--color-text-primary)">{c.name}</bdi>
            {c.nested && <Badge>Group</Badge>}
            {c.name === data.selected && <Badge variant="blue"><span className="text-(--color-text-primary)">Predicted</span></Badge>}
          </div>
          {c.name !== data.selected && <p className="mt-0.5 text-xs">{candidateText(c.reason)}</p>}
        </div>
        <div className="space-y-1 text-xs tabular-nums">
          <p>Probe {ms(c.probeDelayMs)} · penalty {c.probePenalty}</p>
          <p className="font-medium text-(--color-text-primary)">Adjusted {ms(c.adjustedDelayMs)} · penalty {c.penalty}</p>
        </div>
        <div className="space-y-1 text-xs tabular-nums">
          {c.recent ? <>
            <p>{c.recent.failures} failures / {c.recent.outcomes} recent attempts</p>
            <p>Dial {ms(c.recent.adjustedDialMs)} · {c.recent.delaySamples} samples</p>
            {c.recent.penaltyRemainingMs !== null && <p className="font-medium text-(--color-text-primary)">
              Penalty had {Math.ceil(c.recent.penaltyRemainingMs / 1000)} s left at capture
            </p>}
          </> : 'No recent connection samples'}
        </div>
      </div>)}
    </div>
    {data.truncated && <p>Showing {data.candidates.length} of {data.total} candidates.</p>}
    <p className="text-xs">Lower penalties take priority over delay. This prediction covers a new connection. An existing flow or UDP session can use a different path.</p>
  </div>;
}

interface Props {
  settings: ApiSettingsSnapshot;
  snapshot: Overview;
  discard: (message: string) => void;
  decision?: SmartDecision;
  onDecision: (value?: SmartDecision) => void;
}

export function SmartPreview({ settings, snapshot, discard, decision, onDecision }: Props) {
  const [catalog, setCatalog] = useState<SmartCatalog>();
  const [group, setGroup] = useState('');
  const [network, setNetwork] = useState<Transport>('tcp');
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState('');
  const pending = useRef<AbortController | null>(null);
  useEffect(() => () => pending.current?.abort(), []);

  function close() {
    pending.current?.abort();
    pending.current = null;
    setBusy(false);
    setCatalog(undefined);
    onDecision(undefined);
    setMessage('');
  }

  async function preview(name: string, lane: Transport) {
    pending.current?.abort();
    const controller = new AbortController();
    pending.current = controller;
    setBusy(true);
    onDecision(undefined);
    setMessage('');
    setNetwork(lane);
    const signal = AbortSignal.any([controller.signal, AbortSignal.timeout(5000)]);
    const read = (path: string) => request<unknown>(path, { signal, cache: 'no-store', redirect: 'error', referrerPolicy: 'no-referrer' }, settings);
    const changed = () => {
      const now = captureApiSettings();
      return now.secret !== settings.secret || now.baseUrl !== settings.baseUrl;
    };
    try {
      if (changed()) return discard('Controller settings changed. Refresh the snapshot.');
      if (!catalog) {
        const list = await read('/group/smart/list?instanceId=' + snapshot.instanceId);
        signal.throwIfAborted();
        if (!isSmartCatalog(list, snapshot.instanceId) || changed()) return discard('Smart groups changed. Refresh the snapshot.');
        setCatalog(list);
        if (!list.groups.length) return setMessage('No Smart groups are configured on this core.');
        name = list.groups[0];
      }
      setGroup(name);
      const path = '/group/' + encodeURIComponent(name) + '/decision?network=' + lane + '&instanceId=' + snapshot.instanceId;
      const value = await read(path);
      signal.throwIfAborted();
      if (!isDecision(value, snapshot.instanceId, name, lane)) return setMessage('The decision could not be verified.');
      if (changed()) return discard('Controller settings changed. Refresh the snapshot.');
      const current = await readOverview(settings, signal);
      signal.throwIfAborted();
      if (!sameRuntime(snapshot, current) || changed()) return discard('The runtime changed. Refresh the snapshot.');
      onDecision(value);
    } catch (error) {
      if (controller.signal.aborted) return;
      if (error instanceof ApiError && [401,403,409].includes(error.status)) return discard('Access or runtime changed. Check settings and refresh.');
      setMessage(error instanceof ApiError && error.status === 404
        ? 'Smart preview is unavailable on this controller.' : 'Could not read the decision. Try refreshing.');
    } finally {
      if (pending.current === controller) {
        pending.current = null;
        setBusy(false);
      }
    }
  }

  return <section aria-label="Smart routing" className="liquid-glass-card min-w-0 space-y-3 rounded-xl p-4">
    <div className="flex flex-wrap items-center justify-between gap-3">
      <div>
        <h2 className="flex items-center gap-2 text-[15px] font-semibold text-(--color-text-primary)"><Network size={16} /> Smart routing</h2>
        <p className="mt-1 text-xs">See why a member would be selected. No test traffic or changes to scores.</p>
      </div>
      {catalog || busy
        ? <Button variant="ghost" size="icon-sm" aria-label="Close Smart preview" onClick={close}><X size={16} /></Button>
        : <Button variant="outline" size="sm" onClick={() => preview('', 'tcp')}>Explain Smart</Button>}
    </div>
    {!!catalog?.groups.length && <div className="flex flex-wrap items-center gap-2">
      <select aria-label="Smart group" value={group} onChange={e => preview(e.target.value, network)}
        className="config-input min-w-0 max-w-full rounded-lg border border-(--color-border) p-2">
        {catalog.groups.map(name => <option key={name} value={name}>{name}</option>)}
      </select>
      <div role="group" aria-label="Transport" className="flex gap-0.5 rounded-lg bg-black/5 p-0.5 dark:bg-white/10">
        {(['tcp', 'udp'] as const).map(lane => <button key={lane} aria-pressed={network === lane}
          className="cursor-pointer rounded-md px-3 py-1.5 text-xs font-medium aria-pressed:bg-[#0071e3] aria-pressed:text-white"
          onClick={() => preview(group, lane)}>{lane.toUpperCase()}</button>)}
      </div>
      <Button variant="ghost" size="icon-sm" aria-label="Refresh Smart preview" onClick={() => preview(group, network)}><RefreshCw size={14} /></Button>
      {catalog.truncated && <span>Group list limited to 128.</span>}
    </div>}
    {busy && <p role="status">Reading current scores…</p>}
    {message && <p role="status">{message}</p>}
    {decision && <Decision data={decision} />}
  </section>;
}
