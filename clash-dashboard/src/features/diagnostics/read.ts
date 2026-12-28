import { ApiError, request } from '@/lib/api/client';
import type { ApiSettingsSnapshot } from '@/lib/api/client';
import { isFlowId } from '@/lib/flowId';
import { isFlowDetail } from './diagnose';
import { isOverview } from './overview';

export class InvalidSnapshot extends Error {}

async function read(path: string, settings: ApiSettingsSnapshot, signal: AbortSignal) {
  const deadline = AbortSignal.timeout(3000);
  try {
    return await request<unknown>(path, {
      signal: AbortSignal.any([signal, deadline]), cache: 'no-store',
    }, settings);
  } catch (error) {
    // A slow response body can time out after the server rejected access.
    if (error instanceof ApiError) throw error;
    if (deadline.aborted) throw deadline.reason;
    throw error;
  }
}

export async function readOverview(settings: ApiSettingsSnapshot, signal: AbortSignal) {
  const result = await read('/diagnostics', settings, signal);
  if (!isOverview(result)) throw new InvalidSnapshot();
  return result;
}

export async function readDetail(settings: ApiSettingsSnapshot, signal: AbortSignal, id: string, instance: string) {
  if (!isFlowId(id) || !isFlowId(instance)) throw new InvalidSnapshot();
  const result = await read('/flows/' + id + '?instanceId=' + instance, settings, signal);
  if (!isFlowDetail(result, id, instance)) throw new InvalidSnapshot();
  return result;
}

// Never display the controller's raw error body or the request URL.
export function failure(error: unknown, detail: boolean) {
  if (error instanceof ApiError) {
    switch (error.status) {
      case 401:
      case 403: return { clear: true, text: 'Access denied. Check the controller secret in Settings.' };
      case 409: return { clear: true, text: 'The controller was replaced. Refresh to get a new snapshot.' };
      case 404: return detail
        ? { clear: false, text: 'No record is available. It may have expired or be moving to closed history.' }
        : { clear: true, text: 'This controller does not support diagnostics. Check the core version.' };
      default: return { clear: false, text: 'The controller could not complete this request.' };
    }
  }
  if (error instanceof InvalidSnapshot) return { clear: true, text: 'Unexpected diagnostic record. Refresh to verify the current controller.' };
  if (error instanceof DOMException && error.name === 'TimeoutError') return { clear: false, text: 'The controller did not respond within three seconds.' };
  return { clear: false, text: 'Could not read from the controller. Check its address and connection.' };
}
