import { useState } from 'react';
import { Download, ShieldCheck } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { SummaryPreview } from '@/features/connections/SummaryPreview';
import type { Round } from './attribution';
import type { FlowDetail } from './diagnose';
import type { Overview } from './overview';
import { redactedReport, type Application } from './report';
import type { SmartDecision } from './smart';

interface Props {
  snapshot: Overview;
  rounds: Round[];
  detail?: FlowDetail;
  decision?: SmartDecision;
}

function save(text: string) {
  const url = URL.createObjectURL(new Blob([text], { type: 'text/markdown;charset=utf-8' }));
  const link = document.createElement('a');
  link.href = url;
  link.download = 'chimera-diagnostics.md';
  link.click();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function ReportPreview({ snapshot, rounds, detail, decision }: Props) {
  const [application, setApplication] = useState<Application>('unknown');
  const [reviewed, setReviewed] = useState('');
  const text = redactedReport(snapshot, rounds, application, decision, detail);
  const open = reviewed === text;
  return <section aria-label="Diagnostic report" className="liquid-glass-card min-w-0 space-y-3 rounded-xl p-4">
    <div className="flex flex-wrap items-center justify-between gap-3">
      <div>
        <h2 className="flex items-center gap-2 text-[15px] font-semibold text-(--color-text-primary)"><ShieldCheck size={16} /> Diagnostic report</h2>
        <p className="mt-1 text-xs">Omits hosts, names, addresses, IDs, credentials and timestamps. Nothing is uploaded.</p>
      </div>
      <Button size="sm" variant="outline" aria-expanded={open} onClick={() => setReviewed(open ? '' : text)}>
        {open ? 'Hide report' : 'Preview report'}
      </Button>
    </div>
    {rounds.length > 0 && <label className="flex flex-wrap items-center gap-2">
      <span className="font-medium text-(--color-text-primary)">Application check</span>
      <select value={application} className="config-input min-w-0 max-w-full rounded-lg border border-(--color-border) p-2"
        onChange={e => { setApplication(e.target.value as Application); setReviewed(''); }}>
        <option value="unknown">Unconfirmed</option>
        <option value="working">I verified it works</option>
        <option value="failing">The issue persists</option>
      </select>
      <span className="text-xs">Your observation applies only to this round.</span>
    </label>}
    {open && <div className="space-y-3">
      <SummaryPreview key={text} prompt={text} />
      <Button size="sm" variant="outline" onClick={() => save(text)}><Download size={14} /> Download Markdown</Button>
    </div>}
  </section>;
}
