import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { useLocation } from 'react-router-dom';
import { AlertCircle, ArrowRight, ChevronRight, Clock3, RefreshCw, Route, ShieldCheck, X } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { SummaryPreview } from '@/features/connections/SummaryPreview';
import { formatBytes } from '@/features/flows/flowModel';
import { useApiSettingsRevision } from '@/hooks/useApiSettingsRevision';
import { captureApiSettings } from '@/lib/api/client';
import { useInitialFlow } from '@/lib/diagnosticLink';
import { attributeSnapshot, snapshotLifetime, type Round } from './attribution';
import { diagnose, type FlowDetail } from './diagnose';
import { contextNote, labels, routingNote, sameRuntime, timeline, type Overview } from './overview';
import { ProbeComparison } from './ProbeComparison';
import { ReportPreview } from './ReportPreview';
import { SmartPreview } from './SmartPreview';
import type { SmartDecision } from './smart';
import { failure, readDetail, readOverview } from './read';

const time = new Intl.DateTimeFormat(undefined, { hour: '2-digit', minute: '2-digit', second: '2-digit' });
const stamp = new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'medium' });

function Report({ snapshot, detail }: { snapshot: Overview; detail: FlowDetail }) {
  const [preview, showPreview] = useState(false);
  const result = diagnose(detail);
  const context = contextNote(snapshot, detail);
  const flow = detail.lifecycle;
  const tone = { error: 'red', warning: 'amber', neutral: 'blue' }[result.severity];
  return (
    <article className="space-y-4 leading-relaxed">
      <div className="flex flex-wrap items-center gap-2">
        <h2 className="text-xl font-semibold text-(--color-text-primary)">{result.title}</h2>
        <Badge variant={tone}>{flow ? flow.protocol.toUpperCase() : 'Attempt'}</Badge>
      </div>
      <div className="rounded-xl bg-[#0071e3]/[0.06] p-3">
        <div className="flex items-center gap-1.5 font-semibold text-[#0071e3]"><ArrowRight size={14} /> Next check</div>
        <p className="mt-1 text-(--color-text-primary)">{result.hint}</p>
      </div>
      {([['Observed', result.facts], ['Evidence limits', result.gaps]] as const).map(([heading, lines]) => (
        <div key={heading}>
          <h3 className="mb-1 font-semibold text-(--color-text-primary)">{heading}</h3>
          <ul className="list-disc space-y-1 pl-4">{lines.map(line => <li key={line}>{line}</li>)}</ul>
        </div>
      ))}
      <p className="text-xs leading-relaxed">{context}</p>
      <details className="border-y border-(--color-separator) py-3">
        <summary className="cursor-pointer font-medium text-(--color-text-primary)">Local evidence</summary>
        <dl className="mt-3 grid grid-cols-[auto_1fr] gap-x-4 gap-y-2 text-xs tabular-nums">
          <dt>Flow ID</dt><dd className="break-all font-mono">{detail.flowId}</dd>
          {detail.decision && <>
            <dt>Decision</dt><dd>{stamp.format(detail.decision.recordedAtMs)}</dd>
            <dt>At decision</dt><dd>Config {detail.decision.configVersion} · Policy {detail.decision.policyVersion} · Network {detail.decision.networkVersion}</dd>
          </>}
          <dt>At lookup</dt><dd>Config {detail.configVersion} · Policy {detail.policyVersion} · Network {detail.networkVersion}</dd>
          {flow && <>
            <dt>Started</dt><dd>{stamp.format(Date.parse(flow.startedAt))}</dd>
            {flow.closedAt && <><dt>Closure observed</dt><dd>{stamp.format(Date.parse(flow.closedAt))}</dd></>}
            <dt>Transfer</dt><dd>{formatBytes(flow.upload)} up · {formatBytes(flow.download)} down</dd>
          </>}
        </dl>
      </details>
      <Button variant="outline" size="sm" aria-expanded={preview} onClick={() => showPreview(!preview)}>
        <ShieldCheck size={15} /> {preview ? 'Hide preview' : 'Preview for AI'}
      </Button>
      {preview && <SummaryPreview prompt={result.prompt + ' ' + context} />}
    </article>
  );
}

interface Selection { id: string; detail?: FlowDetail; error?: string }

function Capture({ ticket }: { ticket?: unknown }) {
  const [settings] = useState(captureApiSettings);
  const initial = useInitialFlow(ticket, settings);
  const [snapshot, setSnapshot] = useState<Overview>();
  const assessment = useMemo(() => snapshot && attributeSnapshot(snapshot), [snapshot]);
  const [outdated, setOutdated] = useState(false);
  const [problem, setProblem] = useState<string>();
  const [selection, setSelection] = useState<Selection>();
  const [rounds, setRounds] = useState<Round[]>([]);
  const [decision, setDecision] = useState<SmartDecision>();
  const pending = useRef<AbortController | null>(null);

  const discard = useCallback((message: string) => {
    pending.current?.abort();
    setSnapshot(undefined);
    setSelection(undefined);
    setRounds([]);
    setDecision(undefined);
    setProblem(message);
  }, []);

  const select = useCallback((current: Overview, id: string) => {
    pending.current?.abort();
    const controller = new AbortController();
    pending.current = controller;
    setSelection({ id });
    readDetail(settings, controller.signal, id, current.instanceId).then(detail => {
      if (controller.signal.aborted) return;
      if (!sameRuntime(current, detail)) setOutdated(true);
      setSelection({ id, detail });
    }, error => {
      if (controller.signal.aborted) return;
      const issue = failure(error, true);
      if (issue.clear) discard(issue.text);
      else setSelection({ id, error: issue.text });
    });
  }, [settings, discard]);

  useEffect(() => {
    const controller = new AbortController();
    const timer = window.setTimeout(() => discard('Snapshot expired. Refresh to collect current evidence.'), snapshotLifetime);
    readOverview(settings, controller.signal).then(current => {
      if (controller.signal.aborted) return;
      setSnapshot(current);
      if (initial) select(current, initial);
    }, error => {
      if (!controller.signal.aborted) setProblem(failure(error, false).text);
    });
    return () => {
      window.clearTimeout(timer);
      controller.abort();
      pending.current?.abort();
    };
  }, [settings, select, initial, discard]);

  if (problem) return <p role="alert" className="liquid-glass-card flex items-center gap-2 rounded-xl p-5"><AlertCircle size={16} /> {problem}</p>;
  if (!snapshot || !assessment) return <p role="status">Reading the controller…</p>;
  const status = labels(snapshot);
  const routing = routingNote(snapshot);
  const events = timeline(snapshot);
  return (
    <>
      <div className="liquid-glass-card grid grid-cols-2 gap-4 rounded-xl p-4 md:grid-cols-4">
        {[
          ['Network', status.network], ['Passive DNS', status.dns], ['TUN task', status.tun],
          ['Snapshot', time.format(snapshot.capturedAtMs)],
        ].map(([name, value]) => (
          <div key={name} className="space-y-1">
            <p className="text-[11px] font-semibold uppercase tracking-wider">{name}</p>
            <p className="text-lg font-semibold text-(--color-text-primary) tabular-nums">{value}</p>
          </div>
        ))}
      </div>
      {outdated ? <p role="alert" className="liquid-glass-card rounded-xl p-4">
        The runtime changed. Refresh for a new assessment and path comparison.
      </p> : <>
        <section aria-label="Fault attribution" className="liquid-glass-card space-y-1.5 rounded-xl p-4">
          <div className="flex flex-wrap items-center gap-2">
            <h2 className="font-semibold text-(--color-text-primary)">{assessment.title}</h2>
            <Badge variant="blue">{assessment.level} · Snapshot</Badge>
          </div>
          <p className="leading-relaxed">{[...assessment.evidence, assessment.next].join(' ')}</p>
          <p className="text-xs">{assessment.limit}</p>
          {routing && <p className="border-t border-(--color-border) pt-2 text-xs">{routing}</p>}
        </section>
        <SmartPreview settings={settings} snapshot={snapshot} discard={discard} decision={decision} onDecision={setDecision} />
        <ProbeComparison settings={settings} snapshot={snapshot} discard={discard} onResults={setRounds} />
        <ReportPreview key={rounds[0]?.result.requestId ?? 'snapshot'} snapshot={snapshot} rounds={rounds}
          decision={decision} detail={selection?.detail} />
      </>}
      <div className="grid items-start gap-4 lg:grid-cols-[minmax(0,2fr)_minmax(0,3fr)]">
        <section className="liquid-glass-card min-w-0 overflow-hidden rounded-xl">
          <div className="border-b border-(--color-separator) p-4">
            <h2 className="flex items-center gap-2 text-[15px] font-semibold text-(--color-text-primary)"><Clock3 size={16} /> Recent events</h2>
            <p className="mt-1 text-xs">Up to 16 failed or discarded attempts and 16 closures.</p>
          </div>
          <div className="max-h-[55vh] overflow-y-auto">
            {events.length === 0 && <p className="p-4">No recent attempts or closures were recorded.</p>}
            {events.map(event => (
              <button
                key={event.kind + event.flowId}
                type="button"
                aria-pressed={selection?.id === event.flowId}
                onClick={() => select(snapshot, event.flowId)}
                className="flex w-full items-center gap-3 border-b border-(--color-separator) p-4 text-left last:border-b-0 hover:bg-black/[0.03] aria-pressed:bg-[#0071e3]/[0.08]"
              >
                <span className="flex-1">
                  <span className="block font-medium text-(--color-text-primary)">{event.label}</span>
                  <span className="text-xs">{event.kind} · <span className="font-mono">{event.flowId.slice(0, 8)}</span></span>
                </span>
                <span className="text-xs tabular-nums" title={stamp.format(event.at)}>{time.format(event.at)}</span>
                <ChevronRight size={14} aria-hidden="true" />
              </button>
            ))}
          </div>
        </section>
        <section className={'liquid-glass-card min-w-0 rounded-xl p-5 ' + (selection ? 'max-lg:-order-1' : '')} aria-label="Flow diagnosis">
          {selection ? <>
            <div className="mb-3 flex items-center justify-between">
              <span className="font-mono text-xs">Flow {selection.id.slice(0, 8)}</span>
              <Button size="icon-xs" variant="ghost" aria-label="Close diagnosis" onClick={() => {
                pending.current?.abort();
                setSelection(undefined);
              }}><X size={15} /></Button>
            </div>
            {selection.detail ? <Report snapshot={snapshot} detail={selection.detail} />
              : selection.error ? <div role="alert" className="space-y-3"><p>{selection.error}</p>
                <Button size="sm" variant="outline" onClick={() => select(snapshot, selection.id)}>Retry lookup</Button>
              </div> : <p role="status">Reading this flow…</p>}
          </> : <div className="mx-auto max-w-sm space-y-2 px-3 py-10 text-center">
            <Route size={24} className="mx-auto text-[#0071e3]" aria-hidden="true" />
            <h2 className="text-base font-semibold text-(--color-text-primary)">Inspect one flow</h2>
            <p>Choose an event here or select Diagnose in Connections, Network or Flows to check what happened.</p>
          </div>}
        </section>
      </div>
    </>
  );
}

export default function Diagnostics() {
  const revision = useApiSettingsRevision();
  const location = useLocation();
  const [refresh, setRefresh] = useState(0);
  return (
    <div className="space-y-5 p-4 text-[13px] text-(--color-text-secondary) sm:p-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-(--color-text-primary)">Diagnostics</h1>
          <p className="mt-1">Passive snapshot. Optional checks run on request. No route changes or model calls.</p>
        </div>
        <Button variant="outline" onClick={() => setRefresh(n => n + 1)}><RefreshCw size={14} /> Refresh</Button>
      </div>
      <Capture key={[location.key, revision, refresh].join('/')} ticket={refresh === 0 ? location.state?.ticket : undefined} />
    </div>
  );
}
