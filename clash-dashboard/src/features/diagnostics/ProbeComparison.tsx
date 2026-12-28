import { useEffect, useRef, useState } from 'react';
import { GitCompareArrows, X } from 'lucide-react';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { ApiError, captureApiSettings, request, type ApiSettingsSnapshot } from '@/lib/api/client';
import { BackupAdvice } from './BackupAdvice';
import { attributeTarget, recordRound, type Round } from './attribution';
import type { Overview } from './overview';
import {
  comparisonRequest, isProbeOptions, statusLabels,
  type ProbeOptions,
} from './probe';

const endpoint = '/diagnostics/probes';
const localOnly: RequestInit = { cache: 'no-store', redirect: 'error', referrerPolicy: 'no-referrer' };
const secretHint = 'Configure a controller secret and enter it in Settings to enable comparisons.';
const changed = 'The controller, network or policy changed. Refresh before comparing paths.';
const errors = new Map([
  [403, secretHint],
  [404, 'This controller does not support path comparisons.'],
  [408, 'The controller cancelled this comparison.'],
  [422, 'A selection is unavailable. Prepare a new comparison.'],
  [429, 'The controller is busy or cooling down. Wait at least five seconds before trying again.'],
  [503, 'Comparisons are unavailable. Check core support, network readiness and DNS routing.'],
  [504, 'The comparison exceeded its time limit.'],
]);

function stillCurrent(settings: ApiSettingsSnapshot) {
  // A different tab can change storage before this tab receives the event.
  const now = captureApiSettings();
  return settings.baseUrl === now.baseUrl && settings.secret === now.secret;
}

function Results({ snapshot, rounds }: { snapshot: Overview; rounds: Round[] }) {
  const { result, names: proxies } = rounds[0];
  const finding = attributeTarget(snapshot, rounds);
  const rows = [
    { ...result.dns, name: 'DNS' }, { ...result.direct, name: 'DIRECT' },
    ...result.proxies.map((step, i) => ({ ...step, name: 'Proxy · ' + proxies[i] })),
  ];
  return (
    <div role="status" className="min-w-0 space-y-2 rounded-xl bg-[#0071e3]/[0.06] p-4">
      <div className="flex flex-wrap items-center justify-between gap-1 text-xs">
        <strong className="text-(--color-text-primary)">{result.target} · TLS 443</strong>
        <span>{new Date(result.startedAtMs).toLocaleTimeString()} · {result.elapsedMs} ms total</span>
      </div>
      <ul className="divide-y divide-(--color-separator)">
        {rows.map(({ name, status, elapsedMs }) => (
          <li key={name} className="flex flex-wrap items-center gap-2 py-2">
            <bdi className="min-w-0 flex-1 break-all font-medium text-(--color-text-primary)">{name}</bdi>
            <Badge variant={status === 'verified' || status === 'resolved' ? 'green' : status === 'skipped' ? 'gray' : 'amber'}>
              <span aria-hidden="true" className="size-1.5 rounded-full bg-current" />
              <span className="text-(--color-text-primary)">{statusLabels[status]}</span>
            </Badge>
            <span className="min-w-14 text-right text-xs tabular-nums">{status === 'skipped' ? '—' : elapsedMs + ' ms'}</span>
          </li>
        ))}
      </ul>
      <section aria-label="Target diagnosis" className="space-y-1.5 leading-relaxed">
        <div className="flex flex-wrap items-center gap-2">
          <h3 className="font-semibold text-(--color-text-primary)">{finding.title}</h3>
          <Badge variant={finding.level === 'Mixed evidence' ? 'amber' : 'blue'}>{finding.level}</Badge>
        </div>
        {finding.evidence.map(line => <p key={line}>{line}</p>)}
        <p className="text-(--color-text-primary)">{finding.next}</p>
        <p className="text-xs">{finding.limit}</p>
      </section>
      <p className="text-xs">DNS may use the cache or hosts file. Proxies can resolve the same host differently. TLS alone cannot confirm an application response.</p>
    </div>
  );
}

interface Props {
  settings: ApiSettingsSnapshot;
  snapshot: Overview;
  discard: (message: string) => void;
}

export function ProbeComparison({ settings, snapshot, discard }: Props) {
  const [options, setOptions] = useState<ProbeOptions>();
  const [target, setTarget] = useState('');
  const [proxies, setProxies] = useState<string[]>([]);
  const [reference, setReference] = useState<string>();
  const [rounds, setRounds] = useState<Round[]>([]);
  const [showResult, setShowResult] = useState(false);
  const [message, setMessage] = useState('');
  const [busy, setBusy] = useState(false);
  const pending = useRef<AbortController | null>(null);

  // The parent unmounts this panel on refresh, expiry or a settings revision.
  useEffect(() => {
    const hide = () => {
      pending.current?.abort();
      discard('Refresh to collect a new snapshot.');
    };
    window.addEventListener('pagehide', hide);
    return () => {
      window.removeEventListener('pagehide', hide);
      pending.current?.abort();
    };
  }, [discard]);

  function clearResult() {
    setShowResult(false);
    setMessage('');
  }

  // Rechecking the same selection or its shortlist preserves the requested
  // exclusion. A manual edit starts a fresh comparison with no assumed primary.
  function editSelection() {
    clearResult();
    setReference(undefined);
  }

  function cancel() {
    pending.current?.abort();
    pending.current = null;
    setBusy(false);
    setMessage(options ? 'Comparison cancelled here. The controller may take up to 20 seconds to stop.' : '');
  }

  // No effect or retry callback can start a comparison. Each click owns a
  // fresh request ID and the exact controller address and credentials reviewed.
  async function prepareOrRun() {
    if (pending.current || !settings.secret) return;
    if (!stillCurrent(settings)) return discard(changed);
    const controller = new AbortController();
    pending.current = controller;
    clearResult();
    setBusy(true);
    const deadline = AbortSignal.timeout(options ? 22_000 : 3000);
    const signal = AbortSignal.any([controller.signal, deadline]);
    try {
      if (!options) {
        const value = await request<unknown>(endpoint + '?instanceId=' + snapshot.instanceId, { ...localOnly, signal }, settings);
        if (signal.aborted) throw signal.reason;
        if (!stillCurrent(settings) || !isProbeOptions(value, snapshot)) return discard(changed);
        setReference(undefined);
        setOptions(value);
        setTarget(value.targets[0]);
        setProxies([]);
        return;
      }

      const sent = comparisonRequest(options, target, proxies);
      const stop = () => {
        if (!stillCurrent(settings)) return;
        void request(endpoint + '/' + sent.requestId + '?instanceId=' + sent.instanceId, {
          ...localOnly, method: 'DELETE', signal: AbortSignal.timeout(2000), keepalive: true,
        }, settings).catch(() => { /* The server deadline still bounds disconnected clients. */ });
      };
      signal.addEventListener('abort', stop, { once: true });
      try {
        const value = await request<unknown>(endpoint, {
          ...localOnly, method: 'POST', body: JSON.stringify(sent), signal,
        }, settings);
        if (signal.aborted) throw signal.reason;
        const updated = recordRound(snapshot, rounds, sent, value);
        if (!stillCurrent(settings) || !updated) return discard(changed);
        setRounds(updated);
        setShowResult(true);
      } finally {
        signal.removeEventListener('abort', stop);
      }
    } catch (error) {
      if (controller.signal.aborted) return;
      if (!stillCurrent(settings)) return discard(changed);
      if (error instanceof ApiError) {
        if (error.status === 401) return discard('Access denied. Check the controller secret in Settings.');
        if (error.status === 409) return discard(changed);
        if ([403, 404, 422, 503].includes(error.status)) {
          setRounds([]);
          setOptions(undefined);
        }
        setMessage(errors.get(error.status) ?? 'The controller could not complete this request.');
      } else {
        setMessage(deadline.aborted ? 'The controller did not respond in time.' : 'Could not reach the controller.');
      }
    } finally {
      if (pending.current === controller) {
        pending.current = null;
        setBusy(false);
      }
    }
  }

  return (
    <section className="liquid-glass-card space-y-4 rounded-xl p-4" aria-label="Path comparison">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className={options || busy ? 'min-w-0 flex-1' : undefined}>
          <h2 className="flex items-center gap-2 text-[15px] font-semibold text-(--color-text-primary)">
            <GitCompareArrows size={16} /> Path comparison
          </h2>
          <p className="mt-1 text-xs">{settings.secret
            ? 'Compare DNS, DIRECT and up to three proxies. Checks start only when you run them.'
            : secretHint}</p>
        </div>
        {busy ? <Button className="shrink-0" variant="outline" size="sm" onClick={cancel}>Cancel</Button>
          : options ? <Button className="shrink-0" size="icon-sm" variant="ghost" aria-label="Close comparison" onClick={() => {
            editSelection();
            setRounds([]);
            setOptions(undefined);
          }}><X size={16} /></Button>
            : settings.secret && <Button size="sm" variant="outline" onClick={prepareOrRun}>Prepare comparison</Button>}
      </div>
      {options && (
        <div className="grid min-w-0 items-start gap-4 lg:grid-cols-2 lg:grid-rows-[auto_1fr]">
          <fieldset className="min-w-0 space-y-3" disabled={busy}>
            <label className="flex flex-wrap items-center gap-3 font-medium text-(--color-text-primary)">
              Target
              <select className="config-input rounded-lg border border-(--color-border) p-2" value={target}
                onChange={e => { editSelection(); setTarget(e.target.value); }}>
                {options.targets.map(host => <option key={host}>{host}</option>)}
              </select>
            </label>
            <p className="text-xs">{options.proxies.length ? 'Optional proxies · ' + proxies.length + ' of 3 selected'
              : 'No eligible proxies. You can still check DNS and DIRECT.'}
              {options.truncated && ' The controller returned a limited list.'}</p>
            {options.proxies.length > 0 && (
              <div className="grid max-h-36 gap-x-3 gap-y-1 overflow-y-auto sm:grid-cols-2">
                {options.proxies.map(name => {
                  const checked = proxies.includes(name);
                  return (
                    <label key={name} className="flex min-w-0 cursor-pointer items-center gap-2 py-1 has-disabled:opacity-50">
                      <input type="checkbox" checked={checked} disabled={!checked && proxies.length >= 3}
                        onChange={() => {
                          editSelection();
                          setProxies(checked ? proxies.filter(p => p !== name) : [...proxies, name]);
                        }} />
                      <bdi className="break-all">{name}</bdi>
                    </label>
                  );
                })}
              </div>
            )}
            <p className="leading-relaxed">
              The core will resolve <strong>{target}</strong> and attempt TLS on port 443 via DIRECT
              {proxies.map(name => <bdi key={name} className="break-all"> · {name}</bdi>)}.
              {' '}DIRECT exposes your public IP to the target. DNS may update its cache and health observations. No HTTP request is sent to the target.
            </p>
            <div className="flex flex-wrap items-center gap-3">
              <Button size="sm" onClick={prepareOrRun}>{busy ? 'Comparing…' : 'Run comparison'}</Button>
              <span className="text-xs">2 at once · 5 s per check · 20 s total</span>
            </div>
          </fieldset>
          {showResult && <>
            <div className="min-w-0 lg:row-span-2"><Results snapshot={snapshot} rounds={rounds} /></div>
            <BackupAdvice
              snapshot={snapshot}
              rounds={rounds}
              reference={reference}
              setReference={setReference}
              prepare={names => {
                clearResult();
                setProxies(names);
                setMessage('Selection updated locally. Review it before running another comparison.');
              }}
            />
          </>}
        </div>
      )}
      {busy && <p role="status">{options ? 'Checking the selected paths…' : 'Reading comparison options…'}</p>}
      {message && <p role="alert">{message}</p>}
    </section>
  );
}
