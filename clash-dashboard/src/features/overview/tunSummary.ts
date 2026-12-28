import type { TunStatus } from '@/lib/api/types/config';

// The controller reports runner readiness. Only the host can verify routing.
function classify(tun?: TunStatus | null) {
  const routes = tun?.['route-address'];
  const managed = tun?.['auto-route'];
  if (!tun || typeof tun.enable !== 'boolean' || typeof tun.device !== 'string'
    || typeof managed !== 'boolean' || !Array.isArray(routes)
    || !routes.every(value => typeof value === 'string' && value.trim())
    || (!managed && routes.length > 0) || (!tun.enable && (managed || tun.device))) {
    return {
      label: 'Unknown',
      fact: 'The core did not provide a usable TUN status.',
      hint: 'Check whether this core supports TUN status reporting.',
    };
  }
  if (!tun.enable) {
    return {
      label: 'Not ready',
      fact: 'The core reports TUN is not ready. The cause is unknown.',
      hint: 'Check whether TUN is enabled and review the startup log locally.',
    };
  }
  if (!managed) {
    return {
      label: 'Ready',
      fact: 'The core reports TUN is ready with no managed routes.',
      hint: 'Check whether the host manages the routes separately.',
    };
  }
  return {
    label: 'Ready',
    fact: routes.length
      ? 'The core reports TUN is ready with an explicit route list.'
      : 'The core reports TUN is ready with default routes.',
    hint: 'Check which interface the host selects for the destination.',
  };
}

export function summarizeTun(tun?: TunStatus | null) {
  const { label, fact, hint } = classify(tun);
  const evidence = `${fact} Host routes and traffic capture remain unverified.`;
  const prompt = `Explain this Chimera TUN status using only these facts. Suggest one read-only check.\n\n${evidence}`;
  return { label, evidence, hint, prompt };
}
