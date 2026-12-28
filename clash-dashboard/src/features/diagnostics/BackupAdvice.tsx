import { Button } from '@/components/ui/button';
import type { Round } from './attribution';
import { recommend } from './backup';
import type { Overview } from './overview';
import { currentMember } from './probeScope';

interface Props {
  snapshot: Overview;
  rounds: Round[];
  reference?: string;
  setReference: (name?: string) => void;
  prepare: (names: string[]) => void;
}

export function BackupAdvice({ snapshot, rounds, reference: selectedReference, setReference, prepare }: Props) {
  const { candidates, reason } = recommend(snapshot, rounds, selectedReference);
  const { names, result } = rounds[0];
  const current = currentMember(result);
  const reference = current === 'DIRECT' ? undefined : current ?? selectedReference;
  const shortlist = reference === undefined ? candidates.slice(0, 2).map(c => c.name)
    : candidates.length ? [reference, candidates[0].name] : [];

  return (
    <section aria-label="Backup recommendation" className="min-w-0 space-y-2.5 border-t border-(--color-separator) pt-3">
      <div className="flex flex-wrap items-center justify-between gap-1">
        <h3 className="font-semibold text-(--color-text-primary)">{current ? 'Backup recommendation' : 'Compared paths'}</h3>
        <span className="break-all text-xs">{result.target} · {result.serviceId ? 'HTTPS HEAD' : 'TLS 443'}</span>
      </div>
      {current ? <p className="text-xs">Reference at capture · <bdi className="break-all font-medium text-(--color-text-primary)">{current}</bdi></p>
        : !!names.length && <div role="group" aria-label="Reference proxy" className="flex flex-wrap items-center gap-1.5">
        <span className="mr-1 text-xs">Reference proxy</span>
        {[undefined, ...names].map(name => (
          <button
            key={name ?? ''}
            type="button"
            aria-pressed={reference === name}
            aria-label={name === undefined ? 'None (no reference proxy)' : 'Reference ' + name}
            onClick={() => setReference(name)}
            className="max-w-full cursor-pointer rounded-lg border border-(--color-separator) px-2.5 py-1.5 text-xs font-medium hover:bg-black/5 aria-pressed:border-[#0071e3] aria-pressed:bg-[#0071e3]/10 aria-pressed:text-(--color-text-primary)"
          >
            <bdi className="break-all">{name ?? 'No reference'}</bdi>
          </button>
        ))}
      </div>}
      <p className="text-xs leading-relaxed">{reason}</p>
      {candidates.length > 0 && <>
        <ol className="space-y-1.5">
          {candidates.map((node, i) => (
            <li key={node.name} className={'flex flex-wrap items-center justify-between gap-2 rounded-lg px-3 py-2 ' +
              (i === 0 ? 'bg-[#0071e3]/[0.07]' : 'bg-black/[0.025] dark:bg-white/[0.035]')}>
              <span className="text-xs tabular-nums">{i + 1}</span>
              <div className="min-w-0 flex-1">
                <bdi className="break-all font-semibold text-(--color-text-primary)">{node.name}</bdi>
                <p className="text-xs">{node.label} · {node.passes}/{node.checks} passed</p>
              </div>
              <span className="text-xs tabular-nums">{node.medianMs} ms median</span>
            </li>
          ))}
        </ol>
        <p className="text-xs leading-relaxed">
          {result.chain && 'Only full chains count. '}{result.serviceId
            ? 'A matching response below HTTP 400 is required.' : 'Only this round’s TLS passes qualify.'} Recent consistency comes before median successful check time.
          {' '}Up to 8 rounds within 2 minutes. No route changes.
        </p>
        {shortlist.length > 0 && shortlist.length < names.length && (
          <Button variant="outline" size="sm" onClick={() => prepare(shortlist)}>
            {reference ? 'Prepare reference and top backup' : shortlist.length === 1 ? 'Prepare top candidate' : 'Prepare top two'}
          </Button>
        )}
      </>}
    </section>
  );
}
