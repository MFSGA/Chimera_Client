import { useEffect, useRef, useState } from 'react';
import { Network, RefreshCw, X } from 'lucide-react';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { ApiError, captureApiSettings, request, type ApiSettingsSnapshot } from '@/lib/api/client';
import { sameRuntime, type Overview } from './overview';
import { readOverview } from './read';
import {
  candidateText, choiceReason, decisionText, isDecision, isSmartCatalog, learningText, penaltyText, previewTarget, restoredText,
  type PreviewTarget, type SmartCatalog, type SmartChoice, type SmartDecision, type Transport,
} from './smart';

const ms = (value: number | null) => value === null ? '—' : value + ' ms';

function Ranking({ choice }: { choice: SmartChoice }) {
  const s = choice.scores;
  if (!s) return null;
  const change = s.probeLeaderPenalty > s.probePenalty
    ? 'Penalty ' + s.probePenalty + ' → ' + s.probeLeaderPenalty
    : s.probeLeaderDelayMs !== s.probeDelayMs ? ms(s.probeDelayMs) + ' → ' + ms(s.probeLeaderDelayMs)
      : 'Penalty ' + s.probePenalty + ' · ' + ms(s.probeDelayMs);
  const steps = [
    ['Before learning', s.probePosition, change],
    ['After learning', s.scorePosition, s.scoreDelayMs === null ? 'No delay estimate' : ms(s.scoreDelayMs)],
    [choice.scope === 'group' ? 'Group estimate' : 'Predicted choice', choice.position, 'Penalty ' + s.penalty + ' · ' + ms(s.adjustedDelayMs)],
  ];
  return <ol aria-label="Selection steps" className="grid gap-2 text-xs tabular-nums sm:grid-cols-3">
    {steps.map(([label, position, score]) => <li key={label} className="min-w-0 rounded-lg border border-(--color-separator) px-3 py-2">
      <div className="flex flex-wrap items-center justify-between gap-1">
        <span>{label}</span><strong className="text-sm text-(--color-text-primary)">#{position}</strong>
      </div>
      <p className="mt-1">{score}</p>
    </li>)}
  </ol>;
}

function Decision({ data }: { data: SmartDecision }) {
  return <div className="min-w-0 space-y-3" role="status">
    <div className="flex flex-wrap items-center gap-3 rounded-xl bg-[#0071e3]/[0.06] p-3">
      <Badge variant={data.selected ? 'blue' : 'amber'}>{data.network.toUpperCase()}{data.scope && ' · ' + ({ group: 'Group', domain: 'Domain', ip: 'IP' })[data.scope]}</Badge>
      <div className="min-w-0 basis-full sm:flex-1">
        <bdi className="block break-all font-semibold text-(--color-text-primary)">{data.selected ?? 'No eligible member'}</bdi>
        <p className="text-xs">{data.explanation ? choiceReason(data.explanation) : decisionText(data)} · {data.toleranceMs} ms tolerance</p>
      </div>
      <div className="min-w-0 text-xs">Previous choice <bdi className="break-all font-medium text-(--color-text-primary)">{data.previous ?? 'None yet'}</bdi></div>
    </div>
    {data.learning && <div className="flex flex-wrap items-center gap-2 text-xs">
      <Badge variant={['unavailable', 'retryPending'].includes(data.learning.persistence) ? 'amber' : 'gray'}>
        <span className="text-(--color-text-primary)">{learningText(data.learning)}</span>
      </Badge>
      <span>{{
        enabled: 'History is separate for each network and transport.',
        disabled: 'Learning stays in memory until restart.',
        memoryOnly: 'Only samples from the current session are used.',
        unavailable: 'Live learning continues in memory. The existing file is left untouched.',
        retryPending: 'Live learning continues. Saving will retry automatically.',
      }[data.learning.persistence]}</span>
    </div>}
    {data.explanation && <Ranking choice={data.explanation} />}
    <div className="max-h-[26rem] divide-y divide-(--color-separator) overflow-y-auto sm:max-h-80">
      {data.candidates.map(c => <div key={c.name} className="grid items-start gap-2 py-2.5 sm:grid-cols-[minmax(0,1.1fr)_minmax(0,1fr)_minmax(0,1fr)]">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-1.5">
            {c.position !== undefined && <span className="text-xs tabular-nums">#{c.position}</span>}
            <bdi className="break-all font-semibold text-(--color-text-primary)">{c.name}</bdi>
            {c.nested && <Badge>Group</Badge>}
            {c.name === data.selected && <Badge variant="blue"><span className="text-(--color-text-primary)">{data.scope === 'group' ? 'Group estimate' : 'Predicted'}</span></Badge>}
          </div>
          {c.name !== data.selected && <p className="mt-0.5 text-xs">{candidateText(c.reason)}</p>}
        </div>
        <div className="space-y-1 text-xs tabular-nums">
          <p>Probe {ms(c.probeDelayMs)} · penalty {c.probePenalty}</p>
          <p className="font-medium text-(--color-text-primary)">Adjusted {ms(c.adjustedDelayMs)} · penalty {c.penalty}</p>
          {c.penaltySource && <p>{penaltyText(c.penaltySource)}</p>}
        </div>
        <div className="space-y-1 text-xs tabular-nums">
          {c.recent ? <>
            <p>{c.recent.failures} {c.recent.failures === 1 ? 'failure' : 'failures'} / {c.recent.outcomes} recent {c.recent.outcomes === 1 ? 'attempt' : 'attempts'}</p>
            <p>{data.network === 'udp' ? 'Setup' : 'Dial'} {ms(c.recent.adjustedDialMs)} · {c.recent.delaySamples} {c.recent.delaySamples === 1 ? 'sample' : 'samples'}</p>
            {c.recent.restoredFrom && <p className="font-medium text-(--color-text-primary)">{restoredText(c.recent)}</p>}
            {c.recent.penaltyRemainingMs !== null && <p className="font-medium text-(--color-text-primary)">
              Penalty had {Math.ceil(c.recent.penaltyRemainingMs / 1000)} s left at capture
            </p>}
          </> : 'No recent connection samples'}
        </div>
      </div>)}
    </div>
    {data.truncated && <p>Showing {data.candidates.length} of {data.total} candidates.</p>}
    <p className="text-xs">{data.scope === 'group' ? 'Group totals can differ from the history for one destination. ' : ''}Lower penalties take priority over delay. Numbers follow the current provider order. Existing flows can use a different member.</p>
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
  const [supportsTarget, setSupportsTarget] = useState(false);
  const [host, setHost] = useState('');
  const [port, setPort] = useState('443');
  const [confirmed, setConfirmed] = useState<PreviewTarget>();
  const editing = !confirmed && (host !== '' || port !== '443' || (supportsTarget && !decision && !busy));
  const [message, setMessage] = useState('');
  const pending = useRef<AbortController | null>(null);
  useEffect(() => () => pending.current?.abort(), []);

  function clearDecision() {
    pending.current?.abort();
    pending.current = null;
    setBusy(false);
    onDecision(undefined);
    setMessage('');
    setConfirmed(undefined);
  }

  function close() {
    clearDecision();
    setCatalog(undefined);
    setSupportsTarget(false);
    setHost('');
    setPort('443');
  }

  function changeScope(name: string, lane: Transport) {
    if (editing) {
      // A first explicit target lookup may still be pending. Never bind its
      // result to the newly selected group or transport.
      clearDecision();
      setGroup(name);
      setNetwork(lane);
      return;
    }
    void preview(name, lane, confirmed);
  }

  async function preview(name: string, lane: Transport, target?: PreviewTarget) {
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
      const params = new URLSearchParams({ network: lane, instanceId: snapshot.instanceId });
      if (target) {
        params.set('host', target.host);
        params.set('port', String(target.port));
      }
      const path = '/group/' + encodeURIComponent(name) + '/decision?' + params;
      const value = await read(path);
      signal.throwIfAborted();
      if (!isDecision(value, snapshot.instanceId, name, lane, target?.scope)) return setMessage('The decision could not be verified.');
      if (changed()) return discard('Controller settings changed. Refresh the snapshot.');
      const current = await readOverview(settings, signal);
      signal.throwIfAborted();
      if (!sameRuntime(snapshot, current) || changed()) return discard('The runtime changed. Refresh the snapshot.');
      setSupportsTarget(value.scope !== undefined && value.explanation !== undefined);
      setConfirmed(target);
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
      <div className="min-w-0 flex-[1_1_12rem]">
        <h2 className="flex items-center gap-2 text-[15px] font-semibold text-(--color-text-primary)"><Network size={16} /> Smart routing</h2>
        <p className="mt-1 text-xs">See why a member would be selected. No test traffic or changes to scores.</p>
      </div>
      {catalog || busy
        ? <Button variant="ghost" size="icon-sm" aria-label="Close Smart preview" onClick={close}><X size={16} className="text-(--color-text-primary)" /></Button>
        : <Button variant="outline" size="sm" onClick={() => preview('', 'tcp')}>Explain Smart</Button>}
    </div>
    {!!catalog?.groups.length && <div className="flex flex-wrap items-center gap-2">
      <select aria-label="Smart group" value={group} onChange={e => changeScope(e.target.value, network)}
        className="config-input w-full min-w-0 max-w-full rounded-lg border border-(--color-border) p-2 sm:w-auto">
        {catalog.groups.map(name => <option key={name} value={name}>{name}</option>)}
      </select>
      <div role="group" aria-label="Transport" className="flex gap-0.5 rounded-lg bg-black/5 p-0.5 dark:bg-white/10">
        {(['tcp', 'udp'] as const).map(lane => <button key={lane} aria-pressed={network === lane}
          className="cursor-pointer rounded-md px-3 py-1.5 text-xs font-medium aria-pressed:bg-[#0071e3] aria-pressed:text-white"
          onClick={() => changeScope(group, lane)}>{lane.toUpperCase()}</button>)}
      </div>
      <Button variant="ghost" size="icon-sm" aria-label="Refresh Smart preview" disabled={editing || busy} onClick={() => preview(group, network, confirmed)}><RefreshCw size={14} className="text-(--color-text-primary)" /></Button>
      {catalog.truncated && <span>Group list limited to 128.</span>}
    </div>}
    {supportsTarget && <form aria-label="Target preview" autoComplete="off" onSubmit={e => {
      e.preventDefault();
      const target = previewTarget(host, port);
      if (!target) return setMessage('Enter a hostname or IP without a URL and a port from 1 to 65535.');
      void preview(group, network, target);
    }}>
      <div className="flex flex-wrap items-end gap-2">
        <label className="min-w-0 flex-[1_1_9rem] text-xs">Destination
          <input value={host} placeholder="Domain or IP" spellCheck={false} autoCapitalize="none" maxLength={254}
            className="config-input mt-1 block w-full min-w-0 rounded-lg border border-(--color-border) p-2 text-sm"
            onChange={e => { clearDecision(); setHost(e.target.value); }} />
        </label>
        <label className="w-20 text-xs">Port
          <input value={port} inputMode="numeric" maxLength={5}
            className="config-input mt-1 block w-full rounded-lg border border-(--color-border) p-2 text-sm"
            onChange={e => { clearDecision(); setPort(e.target.value); }} />
        </label>
        <Button type="submit" className="mb-0.5" size="sm" disabled={!host || busy}>Preview target</Button>
        {(host || port !== '443' || editing) && <Button variant="outline" size="sm" className="mb-0.5" onClick={() => {
          clearDecision();
          setHost('');
          setPort('443');
          void preview(group, network);
        }}>Clear target</Button>}
      </div>
      <p className="mt-2 text-xs">{confirmed ? 'Group, transport and refresh controls reuse this target. ' : ''}
        The controller URL includes the target and may be logged. Preview does not resolve or contact it.</p>
    </form>}
    {busy && <p role="status">Reading current scores…</p>}
    {message && <p role="status">{message}</p>}
    {decision && <Decision data={decision} />}
  </section>;
}
