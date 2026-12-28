import { unstableNetwork, type Round } from './attribution.ts';
import { sameRuntime, type Overview } from './overview.ts';

interface Candidate {
  name: string;
  passes: number;
  checks: number;
  medianMs: number;
  label: 'Repeated passes' | 'Single check' | 'Mixed history';
}

const priority = { 'Repeated passes': 0, 'Single check': 1, 'Mixed history': 2 };

function compare(a: Candidate, b: Candidate) {
  return priority[a.label] - priority[b.label]
    || (a.checks - a.passes) - (b.checks - b.passes)
    || b.passes - a.passes
    || a.medianMs - b.medianMs;
}

/** An explicit comparison is the only source of candidates. Older results
 * can qualify a current pass, but can never make a failed or absent node win.
 * The order of the user's selections breaks an exact tie. */
export function recommend(snapshot: Overview, rounds: readonly Round[], reference?: string) {
  const candidates: Candidate[] = [];
  const latest = rounds[0];
  if (!latest || !sameRuntime(snapshot, latest.result) || unstableNetwork(snapshot)) {
    return { candidates, reason: 'Refresh after the network settles before choosing a backup.' };
  }
  if (!latest.names.length) return { candidates, reason: 'Include a proxy in a comparison to find a backup.' };
  if (reference !== undefined && !latest.names.includes(reference)) {
    return { candidates, reason: 'Select a reference from this comparison.' };
  }

  for (const [i, name] of latest.names.entries()) {
    if (name === reference || latest.result.proxies[i].status !== 'verified') continue;
    const times: number[] = [];
    let checks = 0;
    // recordRound has already bounded the history by age, size and runtime.
    for (const round of rounds) {
      if (round.result.target !== latest.result.target) continue;
      const step = round.result.proxies[round.names.indexOf(name)];
      if (!step) continue;
      checks++;
      if (step.status === 'verified') times.push(step.elapsedMs);
    }
    times.sort((a, b) => a - b);
    const mid = Math.floor(times.length / 2);
    const medianMs = times.length % 2 ? times[mid] : (times[mid - 1] + times[mid]) / 2;
    candidates.push({
      name, checks, medianMs, passes: times.length,
      label: checks > times.length ? 'Mixed history' : checks > 1 ? 'Repeated passes' : 'Single check',
    });
  }
  candidates.sort(compare);
  if (!candidates.length) return {
    candidates, reason: reference !== undefined
      ? 'No other proxy verified TLS in this round. Compare another candidate.'
      : 'No proxy verified TLS in this round. Try another target before ruling out nodes.',
  };
  const referencePassed = reference !== undefined && latest.result.proxies[latest.names.indexOf(reference)].status === 'verified';
  const reason = candidates[0].label === 'Mixed history'
    ? 'Every verified candidate has recent failures. Recheck before relying on one.'
    : referencePassed ? 'The reference also passed. Keep it and treat the list as standby options.'
      : reference !== undefined ? 'The reference failed this check. The alternatives below reached the same host.'
        : 'Choose a reference to exclude it. The active node and its group are unknown.';
  return { candidates, reason };
}
