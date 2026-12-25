import { memo, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Check, ChevronDown, Copy, ShieldCheck } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { ApiError } from '@/lib/api/client';
import { getNetworkPathDecision } from '@/lib/api/network';
import type { NetworkPathDecisionRecord } from '@/lib/api/types/network';
import { queryKeys } from '@/lib/queryKeys';
import { summarizeRoute } from './routeSummary';

function unavailable(error: Error) {
  if (error instanceof ApiError) {
    if (error.status === 401 || error.status === 403) return 'Check your controller credentials to view this route.';
    if (error.status === 404) return 'No decision found. The record may have expired or this core may not support route details.';
  }
  if (error.name === 'TimeoutError') return 'The controller timed out. Try again.';
  return 'Could not verify the route for this connection.';
}

function SummaryPreview({ prompt }: { prompt: string }) {
  const [state, setState] = useState<'idle' | 'copying' | 'copied' | 'blocked'>('idle');

  async function copy() {
    setState('copying');
    try {
      await navigator.clipboard.writeText(prompt);
      setState('copied');
    } catch {
      setState('blocked');
    }
  }

  return (
    <div className="mt-3 max-w-2xl rounded-xl border border-(--color-border) bg-(--color-surface-float) p-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="inline-flex items-center gap-1.5 font-medium text-(--color-text-primary)">
          <ShieldCheck size={15} aria-hidden="true" /> Redacted preview
        </span>
        <Button size="xs" onClick={copy} disabled={state === 'copying'}>
          {state === 'copied' ? <Check size={13} /> : <Copy size={13} />}
          {state === 'copied' ? 'Copied' : 'Copy for AI'}
        </Button>
      </div>
      <p className="my-2 select-all whitespace-pre-wrap text-(--color-text-primary) leading-relaxed">{prompt}</p>
      <p aria-live="polite" className="text-xs">
        {state === 'blocked'
          ? 'Clipboard unavailable. Select the preview and copy it manually.'
          : 'Only the preview text is copied. Nothing is sent to an AI service.'}
      </p>
    </div>
  );
}

function Decision({ record }: { record: NetworkPathDecisionRecord }) {
  const [open, setOpen] = useState(false);
  const { route, outcome, selectedPath } = record;
  const { label, skipped, changed, hint, prompt } = summarizeRoute(record);
  const name = selectedPath?.interface?.name;
  return (
    <>
      <div role="status" className="flex flex-wrap items-center gap-x-4 gap-y-1">
        <Badge variant={outcome === 'connected' ? 'green' : 'amber'}>{label}</Badge>
        <span style={{ color: 'var(--color-text-primary)' }}>
          {skipped ? 'Route selection was skipped.' : (
            <>
              {route.rule ? <>Rule <strong>{route.rule}</strong> selected</> : 'Selected'} <strong>{route.outbound}</strong>.
              {!route.rule && ' No rule recorded.'}
            </>
          )}
        </span>
        <span>{typeof name === 'string' && name ? `Interface · ${name}` : 'Interface not recorded'}</span>
        {changed && <span>The configuration changed during this attempt.</span>}
      </div>
      <div className="mt-1 flex flex-wrap items-center gap-x-4">
        <span>{hint}</span>
        <button type="button" aria-expanded={open} onClick={() => setOpen(!open)}
          className="inline-flex items-center gap-1 py-1 font-medium text-[#0071e3] hover:underline">
          AI summary <ChevronDown size={14} aria-hidden="true" className={open ? 'rotate-180' : ''} />
        </button>
      </div>
      {open && <SummaryPreview prompt={prompt} />}
    </>
  );
}

// Traffic counters update frequently, even when the selected ID is unchanged.
export const ConnectionExplanation = memo(function ConnectionExplanation({ id }: { id: string }) {
  const { data, error } = useQuery({
    queryKey: queryKeys.network.decision(id),
    queryFn: ({ signal }) => getNetworkPathDecision(id, signal),
    retry: false,
    networkMode: 'always',
    staleTime: Infinity,
    gcTime: 0,
    refetchOnWindowFocus: false,
    refetchOnReconnect: false,
  });

  return (
    <div
      className="sticky left-0 w-fit max-w-[85vw] break-words border-l-2 border-[#0071e3] px-4 py-3 text-[13px]"
      style={{ color: 'var(--color-text-secondary)' }}
    >
      {data && !error ? <Decision key={id} record={data} /> : (
        <span role="status">{error ? unavailable(error) : 'Checking the recorded route…'}</span>
      )}
    </div>
  );
});
