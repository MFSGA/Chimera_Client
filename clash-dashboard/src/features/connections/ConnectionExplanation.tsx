import { useQuery } from '@tanstack/react-query';
import { Badge } from '@/components/ui/badge';
import { ApiError } from '@/lib/api/client';
import { getNetworkPathDecision } from '@/lib/api/network';
import type { NetworkPathDecisionRecord } from '@/lib/api/types/network';
import { queryKeys } from '@/lib/queryKeys';

function unavailable(error: Error) {
  if (error instanceof ApiError) {
    if (error.status === 401 || error.status === 403) return 'Check your controller credentials to view this route.';
    if (error.status === 404) return 'No decision found. The record may have expired or this core may not support route details.';
  }
  if (error.name === 'TimeoutError') return 'The controller timed out. Try again.';
  return 'Could not verify the route for this connection.';
}

function outcomeLabel(outcome: string) {
  switch (outcome) {
    case 'connected': return 'Connected';
    case 'dialFailed': return 'Connection failed';
    case 'pathPlanningFailed': return 'No usable path';
    case 'staleNetworkDiscarded': return 'Discarded after network change';
    case 'staleDecisionDiscarded': return 'Decision superseded';
    default: return 'Outcome unknown';
  }
}

function Decision({ record }: { record: NetworkPathDecisionRecord }) {
  const { route, outcome, selectedPath, configVersion, configVersionAtCompletion } = record;
  const name = selectedPath?.interface?.name;
  return (
    <div className="flex flex-wrap items-center gap-x-4 gap-y-1">
      <Badge variant={outcome === 'connected' ? 'green' : 'amber'}>{outcomeLabel(outcome)}</Badge>
      <span style={{ color: 'var(--color-text-primary)' }}>
        {record.failureKind === 'fakeIpMappingMissing' && route.outbound === 'notEvaluated' ? 'Route selection was skipped.' : (
          <>
            {route.rule ? <>Rule <strong>{route.rule}</strong> selected</> : 'Selected'} <strong>{route.outbound}</strong>.
            {!route.rule && ' No rule recorded.'}
          </>
        )}
      </span>
      <span>{typeof name === 'string' && name ? `Interface · ${name}` : 'Interface not recorded'}</span>
      {configVersionAtCompletion != null && configVersionAtCompletion !== configVersion && (
        <span>The configuration changed during this attempt.</span>
      )}
    </div>
  );
}

export function ConnectionExplanation({ id }: { id: string }) {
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
      role="status"
      className="sticky left-0 w-fit max-w-[85vw] break-words border-l-2 border-[#0071e3] px-4 py-3 text-[13px]"
      style={{ color: 'var(--color-text-secondary)' }}
    >
      {error ? unavailable(error) : data ? <Decision record={data} /> : 'Checking the recorded route…'}
    </div>
  );
}
