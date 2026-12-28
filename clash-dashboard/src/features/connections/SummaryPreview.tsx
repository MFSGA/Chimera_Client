import { useState } from 'react';
import { Check, Copy, ShieldCheck } from 'lucide-react';
import { Button } from '@/components/ui/button';

export function SummaryPreview({ prompt }: { prompt: string }) {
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
