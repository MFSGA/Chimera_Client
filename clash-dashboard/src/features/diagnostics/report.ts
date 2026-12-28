import { attributeSnapshot, attributeTarget, type Round } from './attribution.ts';
import { recommend } from './backup.ts';
import { diagnose, type FlowDetail } from './diagnose.ts';
import { labels, routingNote, sameRuntime, type Overview } from './overview.ts';
import { statusLabels, type Comparison, type Path } from './probe.ts';
import { choiceText, decisionText, isSmartChoice, learningText, reportableDecision, type SmartDecision } from './smart.ts';

export type Application = 'unknown' | 'working' | 'failing';

function line(label: string, step: Path | Comparison['dns']) {
  const http = step.http;
  const response = http ? ' · HTTP ' + (http.statusCode === undefined ? '' : http.statusCode + ' ')
    + ({ matched: 'matched', unexpected: 'unexpected', timedOut: 'timed out', failed: 'failed' })[http.status] : '';
  const timing = step.status === 'skipped' ? '' : ' · ' + step.elapsedMs + ' ms';
  const phase = step.status === 'timedOut' && (step.phase === 'dial' || step.phase === 'tls')
    ? ' during ' + (step.phase === 'dial' ? 'dial' : 'TLS') : '';
  return '- ' + label + ' · ' + statusLabels[step.status] + phase + response + timing;
}

// Construct a new summary from fixed phrases and validated observations.
// Never serialize a controller object, a path name or any raw event detail.
export function redactedReport(snapshot: Overview, rounds: readonly Round[], application: Application,
  smart?: SmartDecision, detail?: FlowDetail) {
  const state = labels(snapshot);
  const finding = attributeSnapshot(snapshot);
  const lines = ['# Chimera Client diagnostics', '',
    'Names, hosts, addresses, credentials, identifiers and timestamps are omitted.',
    'No route or configuration was changed by these checks.', '', '## Controller snapshot',
    '- Controller responded · ' + state.network,
    '- Passive DNS · ' + state.dns,
    '- TUN task · ' + state.tun,
    '- ' + finding.title + ' · ' + finding.level,
    ...finding.evidence.map(fact => '- ' + fact),
    '- ' + finding.limit];
  const routing = routingNote(snapshot);
  if (routing) lines.push('- ' + routing);
  const flow = detail && sameRuntime(snapshot, detail) ? diagnose(detail) : undefined;
  if (flow) {
    lines.push('', '## Selected event', '- ' + flow.title,
      ...flow.facts.map(fact => '- ' + fact), ...flow.gaps.map(gap => '- ' + gap));
  }
  if (smart && reportableDecision(smart, snapshot.instanceId)) {
    const selected = smart.candidates.find(c => c.name === smart.selected);
    const transport = smart.network === 'udp' ? 'UDP' : 'TCP';
    const heading = smart.scope === 'group' ? transport + ' group estimate' : 'New ' + transport + ' connection';
    lines.push('', '## Smart preview', '- ' + heading + (isSmartChoice(smart.explanation) ? '' : ' · ' + decisionText(smart)),
      '- ' + smart.total + (smart.total === 1 ? ' member' : ' members') + ' · ' + smart.toleranceMs + ' ms tolerance');
    if (isSmartChoice(smart.explanation)) lines.push('- ' + choiceText(smart.explanation));
    else if (selected) lines.push('- Selected penalty ' + selected.penalty + (selected.adjustedDelayMs === null ? '' : ' · ' + selected.adjustedDelayMs + ' ms adjusted delay'));
    if (smart.learning) {
      lines.push('- ' + learningText(smart.learning));
      for (const source of ['cache', 'networkReturn']) {
        const n = smart.candidates.filter(c => c.recent?.restoredFrom === source).length;
        const label = source === 'cache' ? 'cached samples' : 'samples from a previous visit to this network';
        if (n) lines.push('- ' + n + (n === 1 ? ' member' : ' members') + ' with ' + label
          + (smart.truncated ? ' among the displayed candidates' : ''));
      }
    }
    if (smart.scope === 'group') lines.push('- Per-destination history can change the choice.');
    lines.push('- This prediction cannot identify a historical route.');
  }
  const current = rounds[0]?.result;
  if (current && sameRuntime(snapshot, current)) {
    const attribution = attributeTarget(snapshot, rounds);
    lines.push('', '## Latest comparison', '- ' + (current.chain ? 'Complete chains and fronts' : current.selector ? 'Manual group' : 'Independent paths')
      + ' · ' + (current.serviceId ? 'HTTPS HEAD' : 'TLS only'),
      line('DNS', current.dns));
    if (detail && sameRuntime(snapshot, detail)) lines.push('- The selected event and this check may involve different destinations.');
    if (!current.chain) lines.push(line('DIRECT', current.direct));
    current.proxies.forEach((p, i) => {
      const pair = current.chainResults?.[i];
      lines.push(line((pair ? 'Front ' : 'Proxy ') + (i + 1), p));
      if (pair) lines.push(line('Chain ' + (i + 1), pair.path));
    });
    const selector = current.selector ?? current.chain?.selector;
    if (selector) {
      const label = current.chain ? 'Chain ' : 'Proxy ';
      lines.push('- Reference at capture · ' + (selector.current === 'DIRECT' ? 'DIRECT' : label + '1'));
      // Use the same ranking as the page. Only export a number in the table
      // above, even when the local name contains Markdown or sensitive text.
      const best = recommend(snapshot, rounds).candidates[0];
      if (best) {
        const number = rounds[0].names.indexOf(best.name) + 1;
        lines.push('- Suggested standby · ' + label + number + ' · ' + best.passes + '/' + best.checks + ' passed');
      } else lines.push('- No standby recommendation for this comparison.');
    }
    lines.push('- ' + attribution.title + ' · ' + attribution.level,
      ...attribution.evidence.map(fact => '- ' + fact),
      '- ' + attribution.limit, '', '## Application check', '- ' + ({
        unknown: 'Unconfirmed', working: 'User reports the application works', failing: 'User reports the issue persists',
      })[application], '', '## Next check', application === 'working'
        ? 'No further action requested. User confirmation applies only to the task checked.' : attribution.next);
  } else {
    lines.push('', '## Next check', flow?.hint ?? finding.next);
  }
  return lines.join('\n');
}
