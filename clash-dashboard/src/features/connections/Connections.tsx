import { Fragment, useState } from 'react';
import { Link } from 'react-router-dom';
import { useMutation } from '@tanstack/react-query';
import { closeAllConnections, closeConnection } from '@/lib/api/connections';
import { isFlowId } from '@/lib/flowId';
import { useDiagnosticLink } from '@/lib/diagnosticLink';
import { getWsUrl } from '@/lib/api/client';
import { ConnectionExplanation } from './ConnectionExplanation';
import { useApiSettingsRevision } from '@/hooks/useApiSettingsRevision';
import { useWebSocket } from '@/hooks/useWebSocket';
import { X, Trash2, Search, ArrowUp, ArrowDown, Activity, Route } from 'lucide-react';
import type { ConnectionsData, Connection } from '@/lib/api/types/connections';

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes}B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)}K`;
  return `${(bytes / 1024 / 1024).toFixed(2)}M`;
}

function formatDuration(start: string): string {
  const diff = Math.floor((Date.now() - new Date(start).getTime()) / 1000);
  if (diff < 60) return `${diff}s`;
  if (diff < 3600) return `${Math.floor(diff / 60)}m ${diff % 60}s`;
  return `${Math.floor(diff / 3600)}h ${Math.floor((diff % 3600) / 60)}m`;
}

function IconBadge({ bg, children }: { bg: string; children: React.ReactNode }) {
  return (
    <div
      className="w-7 h-7 rounded-lg flex items-center justify-center flex-shrink-0"
      style={{ background: bg }}
    >
      {children}
    </div>
  );
}

export function Connections() {
  const diagnose = useDiagnosticLink();
  const [search, setSearch] = useState('');
  const revision = useApiSettingsRevision();
  const [selected, setSelected] = useState<{ id: string; revision: number } | null>(null);
  const wsUrl = getWsUrl('/ws/connections');
  const { lastMessage, readyState } = useWebSocket<ConnectionsData>(wsUrl, { clearOnDisconnect: true });

  const connections = lastMessage?.connections ?? [];
  // Never replay a previous selection after a reconnect or controller switch.
  const expanded = selected?.revision === revision && readyState === 'OPEN' ? selected.id : null;
  if (selected && (!expanded || !connections.some(conn => conn.id === expanded))) {
    setSelected(null);
  }
  const downloadTotal = lastMessage?.downloadTotal ?? 0;
  const uploadTotal = lastMessage?.uploadTotal ?? 0;

  const filtered = connections.filter((conn: Connection) => {
    const q = search.toLowerCase();
    return (
      !q ||
      (conn.metadata.host || '').toLowerCase().includes(q) ||
      conn.rule.toLowerCase().includes(q) ||
      conn.chains?.join(' ').toLowerCase().includes(q) ||
      (conn.metadata.asn || '').toLowerCase().includes(q)
    );
  });

  const closeAllMutation = useMutation({ mutationFn: closeAllConnections });
  const closeOneMutation = useMutation({ mutationFn: closeConnection });

  return (
    <div className="p-6 space-y-4">
      {/* Header */}
      <div className="flex items-center justify-between">
        <h1 className="text-2xl font-bold tracking-tight" style={{ color: 'var(--color-text-primary)' }}>Connections</h1>
        <button
          onClick={() => closeAllMutation.mutate()}
          className="flex items-center gap-1.5 px-3 py-1.5 rounded-full text-[12px] font-medium transition-colors"
          style={{ background: 'rgba(255,59,48,0.1)', color: '#ff3b30' }}
        >
          <Trash2 size={13} />
          Close All
        </button>
      </div>

      {/* Summary InsetGroup card */}
      <div
        className="text-[11px] font-semibold uppercase tracking-[0.06em] px-1"
        style={{ color: 'var(--color-text-secondary)' }}
      >
        Summary
      </div>
      <div className="liquid-glass-card rounded-xl overflow-hidden" style={{ boxShadow: '0 1px 3px rgba(0,0,0,0.08)' }}>
        {[
          {
            icon: <Activity size={14} className="text-white" />,
            bg: '#0071e3',
            label: 'Active Connections',
            value: String(connections.length),
          },
          {
            icon: <ArrowUp size={14} className="text-white" />,
            bg: '#34c759',
            label: 'Total Upload',
            value: formatBytes(uploadTotal),
          },
          {
            icon: <ArrowDown size={14} className="text-white" />,
            bg: '#ff9500',
            label: 'Total Download',
            value: formatBytes(downloadTotal),
          },
        ].map((row, idx, arr) => (
          <div
            key={row.label}
            className="flex items-center gap-3 px-4"
            style={{
              minHeight: 52,
              borderBottom: idx < arr.length - 1 ? '1px solid var(--color-separator)' : 'none',
            }}
          >
            <IconBadge bg={row.bg}>{row.icon}</IconBadge>
            <span className="text-[15px] flex-1" style={{ color: 'var(--color-text-primary)' }}>{row.label}</span>
            <span className="text-[15px] font-mono" style={{ color: 'var(--color-text-secondary)' }}>{row.value}</span>
          </div>
        ))}
      </div>

      {/* Search */}
      <div className="relative">
        <Search size={15} className="absolute left-3.5 top-1/2 -translate-y-1/2" style={{ color: 'var(--color-text-tertiary)' }} />
        <input
          type="text"
          aria-label="Filter connections by host, rule, or chain"
          placeholder="Filter by host, rule, chain…"
          value={search}
          onChange={(e) => {
            setSelected(null);
            setSearch(e.target.value);
          }}
          className="w-full pl-10 pr-4 py-2.5 rounded-xl text-[15px] focus:outline-none transition-shadow"
          style={{
            background: 'var(--color-input-bg)',
            backdropFilter: 'blur(8px)',
            border: '1px solid var(--color-border)',
            color: 'var(--color-text-primary)',
          }}
        />
      </div>

      {/* Connections list */}
      <div className="liquid-glass-card rounded-xl overflow-hidden overflow-x-auto" style={{ boxShadow: '0 1px 3px rgba(0,0,0,0.08)' }}>
        <table className="table-fixed w-full text-sm">
          <thead>
            <tr style={{ borderBottom: '1px solid var(--color-separator)' }}>
              <th className="text-left px-4 py-3 text-[11px] font-semibold uppercase tracking-[0.06em] w-52" style={{ color: 'var(--color-text-secondary)' }}>Host</th>
              <th className="text-left px-4 py-3 text-[11px] font-semibold uppercase tracking-[0.06em] w-32" style={{ color: 'var(--color-text-secondary)' }}>ASN</th>
              <th className="text-left px-4 py-3 text-[11px] font-semibold uppercase tracking-[0.06em] w-24" style={{ color: 'var(--color-text-secondary)' }}>Network</th>
              <th className="text-left px-4 py-3 text-[11px] font-semibold uppercase tracking-[0.06em] w-32" style={{ color: 'var(--color-text-secondary)' }}>Rule</th>
              <th className="text-left px-4 py-3 text-[11px] font-semibold uppercase tracking-[0.06em] w-36" style={{ color: 'var(--color-text-secondary)' }}>Chain</th>
              <th className="text-right px-4 py-3 text-[11px] font-semibold uppercase tracking-[0.06em] w-20" style={{ color: 'var(--color-text-secondary)' }}>Upload</th>
              <th className="text-right px-4 py-3 text-[11px] font-semibold uppercase tracking-[0.06em] w-20" style={{ color: 'var(--color-text-secondary)' }}>Download</th>
              <th className="text-right px-4 py-3 text-[11px] font-semibold uppercase tracking-[0.06em] w-24" style={{ color: 'var(--color-text-secondary)' }}>Duration</th>
              <th className="px-4 py-3 w-10"></th>
            </tr>
          </thead>
          <tbody>
            {filtered.length === 0 ? (
              <tr>
                <td colSpan={9} className="text-center py-10 text-[15px]" style={{ color: 'var(--color-text-tertiary)' }}>
                  No active connections
                </td>
              </tr>
            ) : (
              filtered.map((conn: Connection) => (
                <Fragment key={conn.id}>
                  <tr
                    className="group transition-colors"
                    style={{ borderBottom: '1px solid var(--color-separator-subtle)' }}
                  >
                    <td className="px-4 py-3">
                      <div className="text-[15px] font-medium truncate" style={{ color: 'var(--color-text-primary)' }}>
                        {conn.metadata.host || conn.metadata.destinationIP}
                        {conn.metadata.destinationPort && `:${conn.metadata.destinationPort}`}
                      </div>
                      <div className="flex items-center gap-2 text-[11px]">
                        <button
                          type="button"
                          aria-label={`Explain route to ${conn.metadata.host || conn.metadata.destinationIP || conn.id} from port ${conn.metadata.sourcePort}`}
                          disabled={readyState !== 'OPEN'}
                          aria-expanded={expanded === conn.id}
                          onClick={() => setSelected(expanded === conn.id ? null : { id: conn.id, revision })}
                          className="inline-flex shrink-0 items-center gap-1 py-1 font-medium text-[#0071e3] hover:underline"
                        >
                          <Route size={12} aria-hidden="true" />
                          {expanded === conn.id ? 'Hide route' : 'Explain route'}
                        </button>
                        {readyState === 'OPEN' && isFlowId(conn.id) && (
                          <Link
                            to="/diagnostics"
                            onClick={event => diagnose(event, conn.id)}
                            aria-label={`Diagnose connection to ${conn.metadata.host || conn.metadata.destinationIP || conn.id} from port ${conn.metadata.sourcePort}`}
                            className="shrink-0 py-1 font-medium text-[#0071e3] hover:underline"
                          >
                            Diagnose
                          </Link>
                        )}
                        {conn.metadata.process && (
                          <span className="truncate" style={{ color: 'var(--color-text-tertiary)' }}>{conn.metadata.process}</span>
                        )}
                      </div>
                    </td>
                    <td className="px-4 py-3 text-[12px] truncate" style={{ color: '#0071e3' }}>
                      {conn.metadata.asn || '—'}
                    </td>
                    <td className="px-4 py-3 font-mono whitespace-nowrap text-[13px]" style={{ color: 'var(--color-text-tertiary)' }}>
                      {conn.metadata.network}/{conn.metadata.type}
                    </td>
                    <td className="px-4 py-3 text-[13px] truncate" style={{ color: 'var(--color-text-secondary)' }}>
                      {conn.rule}{conn.rulePayload && ` (${conn.rulePayload})`}
                    </td>
                    <td className="px-4 py-3 text-[13px] truncate" style={{ color: 'var(--color-text-tertiary)' }}>
                      {conn.chains?.join(' → ')}
                    </td>
                    <td className="px-4 py-3 text-right text-[13px] font-mono" style={{ color: '#0071e3' }}>{formatBytes(conn.upload)}</td>
                    <td className="px-4 py-3 text-right text-[13px] font-mono" style={{ color: '#34c759' }}>{formatBytes(conn.download)}</td>
                    <td className="px-4 py-3 text-right text-[13px] font-mono" style={{ color: 'var(--color-text-tertiary)' }}>{formatDuration(conn.start)}</td>
                    <td className="px-4 py-3">
                      <button
                        onClick={() => closeOneMutation.mutate(conn.id)}
                        aria-label={`Close connection to ${conn.metadata.host || conn.id}`}
                        className="p-1 rounded-lg opacity-0 group-hover:opacity-100 transition-opacity"
                        style={{ color: '#ff3b30' }}
                      >
                        <X size={13} />
                      </button>
                    </td>
                  </tr>
                  {expanded === conn.id && (
                    <tr>
                      <td colSpan={9} className="p-0" style={{ background: 'var(--color-fill-subtle)' }}>
                        <ConnectionExplanation id={conn.id} />
                      </td>
                    </tr>
                  )}
                </Fragment>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
