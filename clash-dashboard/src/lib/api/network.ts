import { request } from './client';
import type { ApiSettingsSnapshot } from './client';
import type { EffectiveNetworkPaths, NetworkPathDecisionRecord, PathPreferencePriority, PathPreferenceView, RuntimeNetworkStatus } from './types';

// Network recovery diagnostics
export const getNetworkStatus = () => request<RuntimeNetworkStatus>('/runtime');
export const getEffectiveNetworkPaths = () =>
  request<EffectiveNetworkPaths>('/runtime/network/effective-paths');
export const getNetworkPathDecisions = () =>
  request<NetworkPathDecisionRecord[]>('/runtime/network/path-decisions');
export const getNetworkPathDecision = async (id: string, signal: AbortSignal) => {
  if (!/^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(id)) {
    throw new Error('Invalid connection ID');
  }
  const record = await request<NetworkPathDecisionRecord>(
    `/runtime/network/path-decision/${encodeURIComponent(id)}`,
    { signal: AbortSignal.any([signal, AbortSignal.timeout(2000)]), cache: 'no-store' },
  );
  if (record?.flowId !== id || typeof record.route?.outbound !== 'string' ||
      typeof record.outcome !== 'string' || (record.route.rule != null && typeof record.route.rule !== 'string')) {
    throw new Error('Invalid connection decision');
  }
  return record;
};
export const getNetworkPathPreference = () =>
  request<PathPreferenceView>('/runtime/network/path-preference');
export const updateNetworkPathPreference = (
  priority: PathPreferencePriority[],
  ttlMs?: number,
  settings?: ApiSettingsSnapshot,
) => request<PathPreferenceView>('/runtime/network/path-preference', {
  method: 'PUT',
  body: JSON.stringify({ priority, ...(ttlMs == null ? {} : { ttlMs }) }),
}, settings);
export const clearTemporaryNetworkPathPreference = (settings?: ApiSettingsSnapshot) =>
  request<PathPreferenceView>('/runtime/network/path-preference', { method: 'DELETE' }, settings);
