import { useEffect, useRef, useState } from 'react';
import { GitCompareArrows, X } from 'lucide-react';
import { ComparisonResults } from './ComparisonResults';
import { Button } from '@/components/ui/button';
import { ApiError, captureApiSettings, request, type ApiSettingsSnapshot } from '@/lib/api/client';
import { BackupAdvice } from './BackupAdvice';
import { recordRound, type Round } from './attribution';
import type { Overview } from './overview';
import {
  comparisonRequest, isProbeOptions,
  type ProbeOptions,
} from './probe';
import { currentMember, optionsPath, sameScope, scopeKey, validSelection } from './probeScope';

const endpoint = '/diagnostics/probes';
const localOnly: RequestInit = { cache: 'no-store', redirect: 'error', referrerPolicy: 'no-referrer' };
const secretHint = 'Configure a controller secret and enter it in Settings to enable comparisons.';
const changed = 'The controller, selection, network or policy changed. Refresh before comparing paths.';
const errors = new Map([
  [403, secretHint],
  [404, 'This controller does not support path comparisons.'],
  [408, 'The controller cancelled this comparison.'],
  [422, 'This selection cannot be checked in isolation. Choose another group or chain.'],
  [429, 'The controller is busy or cooling down. Wait at least five seconds before trying again.'],
  [503, 'Comparisons are unavailable. Check core support, network readiness and DNS routing.'],
  [504, 'The comparison exceeded its time limit.'],
]);

function stillCurrent(settings: ApiSettingsSnapshot) {
  // A different tab can change storage before this tab receives the event.
  const now = captureApiSettings();
  return settings.baseUrl === now.baseUrl && settings.secret === now.secret;
}

interface Props {
  settings: ApiSettingsSnapshot;
  snapshot: Overview;
  discard: (message: string) => void;
  onResults: (rounds: Round[]) => void;
}

export function ProbeComparison({ settings, snapshot, discard, onResults }: Props) {
  const [options, setOptions] = useState<ProbeOptions>();
  const [target, setTarget] = useState('');
  const [serviceId, setServiceId] = useState<string>();
  const service = options?.services?.find(item => item.id === serviceId);
  const current = options && currentMember(options);
  const limit = options?.chain ? 2 : 3;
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

  // Revisions are verified at the end of the round. Do not leave a live
  // recommendation on screen after a tab switch or past the evidence window.
  useEffect(() => {
    if (!showResult) return;
    const expire = () => {
      setShowResult(false);
      setRounds([]);
      onResults([]);
      setMessage('Results expired. Run another comparison to verify the current paths.');
    };
    const hide = () => { if (document.hidden) expire(); };
    const timer = window.setTimeout(expire, 120_000);
    document.addEventListener('visibilitychange', hide);
    return () => {
      window.clearTimeout(timer);
      document.removeEventListener('visibilitychange', hide);
    };
  }, [showResult, onResults]);

  function clearResult() {
    onResults([]);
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
  async function prepareOrRun(key?: string) {
    if (pending.current || !settings.secret) return;
    if (!stillCurrent(settings)) return discard(changed);
    const controller = new AbortController();
    pending.current = controller;
    clearResult();
    setBusy(true);
    const deadline = AbortSignal.timeout(options && key === undefined ? 25_000 : 5500);
    const signal = AbortSignal.any([controller.signal, deadline]);
    try {
      const readOptions = async (key: string) => {
        const value = await request<unknown>(optionsPath(snapshot.instanceId, key), { ...localOnly, signal }, settings);
        signal.throwIfAborted();
        if (!stillCurrent(settings) || !isProbeOptions(value, snapshot) || scopeKey(value) !== key) return;
        return value;
      };
      if (!options || key !== undefined) {
        const value = await readOptions(key ?? '');
        if (!value) return discard(changed);
        setReference(undefined);
        setOptions(value);
        setServiceId(undefined);
        setTarget(value.targets[0]);
        const fixed = currentMember(value);
        setProxies(fixed && fixed !== 'DIRECT' ? [fixed] : []);
        setRounds([]);
        return;
      }

      const sent = comparisonRequest(options, target, proxies, serviceId);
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
        const updated = recordRound(snapshot, rounds, sent, value, service);
        if (!stillCurrent(settings) || !updated) return discard(changed);
        if (sent.selector || sent.chain) {
          const current = await readOptions(scopeKey(sent));
          if (!current || !sameScope(current, sent) || sent.proxies.some(p => !current.proxies.includes(p))) return discard(changed);
        }
        if (document.hidden) return setMessage('Return to this tab and run a fresh check.');
        onResults(updated);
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
        if ([403, 404, 503].includes(error.status) || (error.status === 422 && key === undefined)) {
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
            ? 'Compare a target through individual proxies, a manual group or a configured chain. Each check requires a click.'
            : secretHint}</p>
        </div>
        {busy ? <Button className="shrink-0" variant="outline" size="sm" onClick={cancel}>Cancel</Button>
          : options ? <Button className="shrink-0" size="icon-sm" variant="ghost" aria-label="Close comparison" onClick={() => {
            editSelection();
            setRounds([]);
            setOptions(undefined);
          }}><X size={16} /></Button>
            : settings.secret && <Button size="sm" variant="outline" onClick={() => prepareOrRun()}>Prepare comparison</Button>}
      </div>
      {options && (
        <div className={'grid min-w-0 items-start gap-4 ' + (showResult ? 'lg:grid-cols-2 lg:grid-rows-[auto_1fr]' : 'max-w-2xl')}>
          <fieldset className="min-w-0 space-y-3" disabled={busy}>
            <div className="grid min-w-0 gap-3">
              <label className="grid min-w-0 gap-1 font-medium text-(--color-text-primary)">
                Compare
                <select className="config-input min-w-0 w-full rounded-lg border border-(--color-border) p-2"
                  aria-label="Comparison scope" value={scopeKey(options)} onChange={e => prepareOrRun(e.target.value)}>
                  <option value="">Individual paths</option>
                  {!!options.groups?.length && <optgroup label="Manual groups">
                    {options.groups.map(name => <option key={name} value={'group/' + name}>Group · {name}</option>)}
                  </optgroup>}
                  {!!options.chains?.length && <optgroup label="Proxy chains">
                    {options.chains.map(name => <option key={name} value={'chain/' + name}>Chain · {name}</option>)}
                  </optgroup>}
                </select>
              </label>
              <label className="grid min-w-0 gap-1 font-medium text-(--color-text-primary)">
                Target
                <select className="config-input min-w-0 w-full rounded-lg border border-(--color-border) p-2"
                  aria-label="Target" value={serviceId ? 'http/' + serviceId : 'tls/' + target}
                  onChange={e => {
                    const key = e.target.value;
                    const profile = options.services?.find(p => 'http/' + p.id === key);
                    editSelection();
                    setServiceId(profile?.id);
                    setTarget(profile?.host ?? key.slice(4));
                  }}>
                  {options.targets.map(host => <option key={host} value={'tls/' + host}>TLS · {host}</option>)}
                  {!!options.services?.length && <optgroup label="Service profiles">
                    {options.services.map(p => <option key={p.id} value={'http/' + p.id}>HEAD · {p.id} · {p.host}</option>)}
                  </optgroup>}
                </select>
              </label>
            </div>
            {current && <p className="leading-relaxed">
              {options.chain ? 'Current chain' : 'Current selection'} · <bdi className="break-all font-medium text-(--color-text-primary)">
                {[current, ...(options.chain?.hops.slice(1) ?? [])].join(' → ')}
              </bdi>
            </p>}
            <p className="text-xs">{options.proxies.length ? (options.chain ? 'Fronts' : 'Proxies') + ' · ' + proxies.length + ' of ' + limit + ' selected'
              : 'No eligible proxies for this scope.'}
              {(options.truncated || options.groupsTruncated || options.chainsTruncated) && ' The controller returned a limited list.'}</p>
            {options.proxies.length > 0 && (
              <div className="grid max-h-36 gap-x-3 gap-y-1 overflow-y-auto sm:grid-cols-2">
                {options.proxies.map(name => {
                  const checked = proxies.includes(name);
                  return (
                    <label key={name} className="flex min-w-0 cursor-pointer items-center gap-2 py-1 has-disabled:opacity-50">
                      <input type="checkbox" checked={checked} disabled={current === name || (!checked && proxies.length >= limit)}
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
            <div className="space-y-1.5 rounded-xl bg-black/[0.035] p-3 text-xs leading-relaxed dark:bg-white/5">
              <p className="font-semibold text-(--color-text-primary)">Before you run</p>
              <p>The core will resolve <strong className="break-all">{target}</strong> and check TLS on port 443.
                {' '}DNS may update its cache and health observations.</p>
              {service ? <p>Send one <strong>HEAD</strong> per path to <bdi className="break-all">{service.path}</bdi>.
                {' '}Expected HTTP {service.expectedStatus}. No cookies, credentials or redirects. Each path uses the checked public IP.</p>
                : <p>No HTTP request is sent to the target.</p>}
              {options.chain
                ? <p>Compare each front alone and through <bdi className="break-all">{options.chain.hops.slice(1).join(' → ')}</bdi>. No DIRECT check.</p>
                : service && !service.allowDirect ? <p>DIRECT is disabled for this service. Select a proxy.</p>
                  : <p>DIRECT exposes your public IP to the target.</p>}
              {proxies.length > 0 && <p className="break-all">Selected · <bdi>{proxies.join(' · ')}</bdi></p>}
            </div>
            <div className="flex flex-wrap items-center gap-3">
              <Button size="sm" disabled={busy || !validSelection(options, proxies, service)}
                onClick={() => prepareOrRun()}>{busy ? 'Checking…' : 'Run comparison'}</Button>
              <span className="text-xs">2 at once · 5 s per check · 20 s total</span>
            </div>
            {!validSelection(options, proxies, service) && <p className="text-xs" role="status">
              {current === 'DIRECT' && service && !service.allowDirect
                ? 'The current reference uses DIRECT. Choose another scope or target.'
                : options.selector ? 'Choose at least one alternative in the same group.' : 'Select a proxy to continue.'}
            </p>}
          </fieldset>
          {showResult && <>
            <div className="min-w-0 lg:row-span-2"><ComparisonResults snapshot={snapshot} rounds={rounds} /></div>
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
