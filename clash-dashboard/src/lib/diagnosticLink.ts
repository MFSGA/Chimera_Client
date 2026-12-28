import { useEffect, useMemo, useState, type MouseEvent } from 'react';
import { useNavigate } from 'react-router-dom';
import { captureApiSettings, type ApiSettingsSnapshot } from './api/client';
import { isFlowId } from './flowId';
import { getSettingsRevision } from './settings';

// Only an opaque ticket enters browser history. A reload loses the pending selection.
let pending: { ticket: string; flowId: string; revision: number; settings: ApiSettingsSnapshot } | undefined;

export function useDiagnosticLink() {
  const navigate = useNavigate();
  const revision = getSettingsRevision();
  // A connections update can re-render this list every second. Read local
  // settings once per revision, and never generate tickets for unclicked rows.
  const source = useMemo(() => ({ revision, settings: captureApiSettings() }), [revision]);

  return (event: MouseEvent<HTMLAnchorElement>, flowId: string) => {
    // Leave modified clicks to the browser. New tabs open the overview alone.
    if (event.button !== 0 || event.metaKey || event.ctrlKey || event.altKey || event.shiftKey) return;
    event.preventDefault();
    const ticket = crypto.getRandomValues(new Uint32Array(4)).join('-');
    pending = { ticket, flowId, ...source };
    void navigate('/diagnostics', { state: { ticket } });
  };
}

export function useInitialFlow(ticket: unknown, settings: ApiSettingsSnapshot) {
  const [flowId] = useState(() => {
    const entry = pending;
    if (!entry || entry.ticket !== ticket || entry.revision !== getSettingsRevision()) return;
    // Another tab can change storage before the storage event reaches this tab.
    if (entry.settings.baseUrl !== settings.baseUrl || entry.settings.secret !== settings.secret) return;
    return isFlowId(entry.flowId) ? entry.flowId : undefined;
  });

  // Consume after mount so StrictMode can run the initializer twice.
  useEffect(() => {
    if (pending?.ticket === ticket) pending = undefined;
  }, [ticket]);
  return flowId;
}
