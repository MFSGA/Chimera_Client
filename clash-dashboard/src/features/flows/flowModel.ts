import type { DefaultLink, DefaultNode } from '@nivo/sankey';
import type { FlowRecord } from '@/hooks/useFlows';

// ─── Formatting ────────────────────────────────────────────────────────────────

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes}B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)}KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / 1024 / 1024).toFixed(2)}MB`;
  return `${(bytes / 1024 / 1024 / 1024).toFixed(2)}GB`;
}

export function formatRelative(iso: string): string {
  const diffMs = Date.now() - new Date(iso).getTime();
  const s = Math.floor(diffMs / 1000);
  if (s < 5) return 'just now';
  if (s < 60) return `${s}s ago`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m ago`;
  const h = Math.floor(m / 60);
  return `${h}h ago`;
}

export function countryFlag(code: string): string {
  if (!/^[A-Z]{2}$/.test(code)) return '';
  const offset = 0x1F1E6 - 65;
  return String.fromCodePoint(code.charCodeAt(0) + offset) +
         String.fromCodePoint(code.charCodeAt(1) + offset);
}

// ─── Protocol colours ───────────────────────────────────────────────────────────

const PROTOCOL_COLORS: Record<string, string> = {
  TCP: '#0071e3',
  UDP: '#ff9500',
  QUIC: '#5ac8fa',
  HTTP: '#34c759',
  HTTPS: '#30d158',
};

export function protocolColor(protocol: string): string {
  return PROTOCOL_COLORS[protocol.toUpperCase()] ?? '#8e8e93';
}

// ─── Sankey types ───────────────────────────────────────────────────────────────

export type FlowNode = DefaultNode;

export interface FlowLink extends DefaultLink {
  dstPort: number;
  protocol: string;
  uploadTotal: number;
  downloadTotal: number;
  connCount: number;
  rule: string;
}

// ─── Sankey data builder ────────────────────────────────────────────────────────

interface SankeyData {
  nodes: FlowNode[];
  links: FlowLink[];
}

export function flowMapLayout(width: number) {
  // Fixed margins can reverse the left-to-right flow on a phone.
  const nodeThickness = 14;
  const minLinkWidth = 48;
  const available = width - 2 * nodeThickness - minLinkWidth;
  const side = Math.max(0, Math.min(140, Math.floor(available / 2)));
  return { nodeThickness, margin: { top: 20, right: side, bottom: 20, left: side } };
}

export function hasFlowVolume({ uploadTotal, downloadTotal, bytesTotal }: FlowRecord): boolean {
  return Number.isSafeInteger(uploadTotal) && uploadTotal >= 0
    && Number.isSafeInteger(downloadTotal) && downloadTotal >= 0
    && Number.isSafeInteger(bytesTotal) && bytesTotal === uploadTotal + downloadTotal;
}

export function buildSankeyData(flows: FlowRecord[]): SankeyData {
  // The controller has already grouped connections by host, port and protocol.
  // srcIps is a set of observed addresses with no counters for individual IPs.
  const top = flows.filter(flow => hasFlowVolume(flow) && flow.bytesTotal > 0
    && Number.isSafeInteger(flow.connCount) && flow.connCount > 0)
    .sort((a, b) => b.bytesTotal - a.bytesTotal).slice(0, 15);
  const singleIps = new Set<string>();
  for (const { srcIps } of top) {
    if (srcIps.length === 1) singleIps.add(srcIps[0]);
  }

  const nodeIds = new Set<string>();
  const links: FlowLink[] = [];
  for (const flow of top) {
    const { srcIps, dstHost, dstPort, protocol, uploadTotal, downloadTotal, connCount, rule } = flow;
    const source = srcIps.length === 0 ? 'src:Unknown source'
      : srcIps.length > 1 ? 'src:Multiple sources'
      : singleIps.size > 5 ? 'src:Single sources' : `src:${srcIps[0]}`;
    const target = `dst:${dstHost || `port-${dstPort}`}`;
    nodeIds.add(source);
    nodeIds.add(target);
    const color = protocolColor(protocol);
    links.push({
      source, target, value: flow.bytesTotal, startColor: color, endColor: color,
      dstPort, protocol, uploadTotal, downloadTotal, connCount, rule,
    });
  }
  return { nodes: Array.from(nodeIds, id => ({ id })), links };
}
