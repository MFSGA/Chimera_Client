import { useWebSocket } from './useWebSocket';
import { getWsUrl } from '../lib/api/client';

export interface FlowRecord {
  dstHost: string;
  dstPort: number;
  protocol: string;
  srcIps: string[];
  connCount: number;
  activeCount: number;
  closedCount: number;
  uploadTotal: number;
  downloadTotal: number;
  bytesTotal: number;
  rule: string;
  rulePayload: string;
  chains: string[];
  flowIds?: string[];
  networkPaths?: Array<{
    interface: { name: string; index: number };
    family: 'ipv4' | 'ipv6';
    sourceAddress: string | null;
    networkGeneration: number;
  }>;
  endReasons?: Record<string, number>;
  asn: string | null;
  country: string | null;
  lastSeen: string;
}

interface UseFlowsReturn {
  flows: FlowRecord[];
  readyState: import('./useWebSocket').ReadyState;
}

export function useFlows(includeClosed = true): UseFlowsReturn {
  const url = getWsUrl(`/ws/flows?interval=5&top=50&include_closed=${includeClosed}`);
  const { lastMessage, readyState } = useWebSocket<FlowRecord[]>(url, { clearOnDisconnect: true });
  return { flows: readyState === 'OPEN' && Array.isArray(lastMessage) ? lastMessage : [], readyState };
}
