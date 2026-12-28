import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Activity } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { SummaryPreview } from '@/features/connections/SummaryPreview';
import { ApiError } from '@/lib/api/client';
import { getDnsHealth } from '@/lib/api/dns';
import { queryKeys } from '@/lib/queryKeys';
import { summarizeDnsHealth } from './dnsSummary';

function readError(error: Error) {
  if (error instanceof ApiError) {
    if (error.status === 401 || error.status === 403) return 'Check your controller credentials.';
    if (error.status === 404) return 'This core does not provide DNS health observations.';
  }
  if (error.name === 'TimeoutError') return 'The controller timed out. Try again.';
  return 'Could not verify DNS health. Try again.';
}

function HealthResult({ summary }: { summary: ReturnType<typeof summarizeDnsHealth> }) {
  const [open, setOpen] = useState(false);
  return (
    <div className="mt-3 border-t border-(--color-separator) pt-3 text-[13px]">
      <div role="status" className="flex flex-wrap items-center gap-x-3 gap-y-1">
        <strong className="text-(--color-text-primary)">{summary.label}</strong>
        {summary.scope && <span>{summary.scope}</span>}
        <button type="button" aria-expanded={open} onClick={() => setOpen(!open)}
          className="py-1 font-medium text-[#0071e3] hover:underline">
          {open ? 'Hide AI summary' : 'AI summary'}
        </button>
      </div>
      <p className="mt-1">{summary.hint}</p>
      {open && <SummaryPreview prompt={summary.prompt} />}
    </div>
  );
}

export function ResolverHealth() {
  const { data, dataUpdatedAt, error, isFetching, refetch } = useQuery({
    queryKey: queryKeys.dnsHealth(),
    queryFn: async ({ signal }) => summarizeDnsHealth(await getDnsHealth(signal), Math.floor(Date.now() / 1000)),
    enabled: false,
    networkMode: 'always',
    gcTime: 0,
    retry: false,
  });
  return (
    <section aria-label="Resolver health" className="liquid-glass-card rounded-xl p-4 text-(--color-text-secondary)">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="flex items-center gap-2 text-[15px] font-semibold text-(--color-text-primary)">
            <Activity size={16} className="text-[#0071e3]" aria-hidden="true" /> Resolver health
          </h2>
          <p className="mt-1 text-[13px]">
            Reads existing observations without querying a hostname.
            {data && !isFetching && !error && ` Snapshot taken at ${new Date(dataUpdatedAt).toLocaleTimeString()}.`}
          </p>
        </div>
        <Button size="sm" disabled={isFetching} onClick={() => void refetch()}>
          {isFetching ? 'Reading…' : dataUpdatedAt ? 'Refresh health' : 'Check health'}
        </Button>
      </div>
      {!isFetching && (error
        ? <p className="mt-3 text-[13px]" role="status">{readError(error)}</p>
        : data && <HealthResult key={dataUpdatedAt} summary={data} />)}
    </section>
  );
}
