import { Badge } from '@/components/ui/badge';
import { attributeTarget, type Round } from './attribution';
import { statusLabels, type Comparison, type Path } from './probe';
import type { Overview } from './overview';

const skipped = {
  chainOnly: 'Chain comparison only',
  directDisabled: 'Profile excludes DIRECT',
  noPublicAddress: 'No public address',
};
const responses = {
  matched: 'as expected', unexpected: 'outside expected range', timedOut: 'timed out', failed: 'response failed',
};

function Reading({ label, step }: { label: string; step: Path | Comparison['dns'] }) {
  const { status, reason, elapsedMs, dialMs, tlsMs, http } = step;
  const times = [
    dialMs !== undefined && 'Dial ' + dialMs + ' ms',
    tlsMs !== undefined && 'TLS ' + tlsMs + ' ms',
    http && 'HTTP ' + http.elapsedMs + ' ms',
  ].filter(Boolean);
  const timeout = status === 'timedOut' && (step.phase === 'dial' || step.phase === 'tls') ? ' during ' + step.phase.toUpperCase() : '';
  return <li className="space-y-1 py-2.5">
    <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
      <bdi className="min-w-0 basis-full font-medium text-(--color-text-primary) [overflow-wrap:anywhere] sm:flex-1">{label}</bdi>
      <Badge className="gap-1.5" variant={status === 'verified' || status === 'resolved' ? 'green' : status === 'skipped' ? 'gray' : 'amber'}>
        <span aria-hidden="true" className="size-1.5 rounded-full bg-current" />
        <span className="text-(--color-text-primary)">{statusLabels[status]}{timeout}</span>
      </Badge>
      <span className="ml-auto min-w-14 text-right text-xs tabular-nums">{status === 'skipped' ? '—' : elapsedMs + ' ms'}</span>
    </div>
    {reason && <p className="text-xs">{skipped[reason]}</p>}
    {times.length > 0 && <p className="text-xs tabular-nums">{times.join(' · ')}</p>}
    {http && <Badge variant={http.status === 'matched' && http.statusCode! < 400 ? 'green' : 'amber'}>
      <span className="text-(--color-text-primary)">HTTP {http.statusCode} · {responses[http.status]}</span>
    </Badge>}
  </li>;
}

export function ComparisonResults({ snapshot, rounds }: { snapshot: Overview; rounds: Round[] }) {
  const { result, names } = rounds[0];
  const finding = attributeTarget(snapshot, rounds);
  return (
    <div role="status" className="min-w-0 space-y-2 rounded-xl bg-[#0071e3]/[0.06] p-4">
      <div className="flex flex-wrap items-center justify-between gap-1 text-xs">
        <strong className="break-all text-(--color-text-primary)">{result.target} · {result.serviceId ? 'HTTPS HEAD' : 'TLS 443'}</strong>
        <span>{new Date(result.startedAtMs).toLocaleTimeString()} · {result.elapsedMs} ms total</span>
      </div>
      <ul className="divide-y divide-(--color-separator)">
        <Reading label="DNS" step={result.dns} />
        {!result.chain && <Reading label="DIRECT" step={result.direct} />}
        {result.proxies.flatMap((step, i) => {
          const pair = result.chainResults?.[i];
          return pair ? [
            <Reading key={'solo/' + i} label={'Front ' + (i + 1) + ' · ' + names[i]} step={step} />,
            <Reading key={'full/' + i} label={'Chain ' + (i + 1) + ' · ' + [names[i], ...result.chain!.hops.slice(1)].join(' → ')} step={pair.path} />,
          ] : [<Reading key={i} label={'Proxy ' + (i + 1) + ' · ' + names[i]} step={step} />];
        })}
      </ul>
      <section aria-label="Target diagnosis" className="space-y-1.5 leading-relaxed">
        <div className="flex flex-wrap items-center gap-2">
          <h3 className="font-semibold text-(--color-text-primary)">{finding.title}</h3>
          <Badge variant={finding.level === 'Mixed evidence' ? 'amber' : 'blue'}><span className="text-(--color-text-primary)">{finding.level}</span></Badge>
        </div>
        {finding.evidence.map((line, i) => <p key={i}>{line}</p>)}
        <p className="text-(--color-text-primary)">{finding.next}</p>
        <p className="text-xs">{finding.limit}</p>
      </section>
      <p className="text-xs">DNS may use the cache or hosts file. {result.serviceId
        ? 'Each path uses the same checked public address. HTTP status alone cannot confirm application recovery.'
        : 'Proxies may resolve the host independently. TLS alone cannot confirm an application response.'}</p>
    </div>
  );
}
