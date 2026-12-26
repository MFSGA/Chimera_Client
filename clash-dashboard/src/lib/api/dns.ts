import { request } from './client';
import type { DnsHealthSnapshot, DNSQueryResult } from './types/dns';

// DNS
export const queryDNS = (name: string, type: string) =>
  request<DNSQueryResult>(`/dns/query?name=${encodeURIComponent(name)}&type=${encodeURIComponent(type)}`);

export const getDnsHealth = (signal: AbortSignal) =>
  request<DnsHealthSnapshot>('/dns/health', {
    signal: AbortSignal.any([signal, AbortSignal.timeout(2000)]),
    cache: 'no-store',
  });
