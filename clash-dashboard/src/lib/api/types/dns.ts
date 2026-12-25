export interface DNSQueryResult {
  Answer?: Array<{
    TTL: number;
    data: string;
    name: string;
    type: number;
  }>;
  Authority?: Array<{
    TTL: number;
    data: string;
    name: string;
    type: number;
  }>;
  Additional?: Array<{
    TTL: number;
    data: string;
    name: string;
    type: number;
  }>;
  Question: Array<{ name: string; qtype: number; qclass: number }>;
  Status: number;
  TC: boolean;
  RD: boolean;
  RA: boolean;
  AD: boolean;
  CD: boolean;
}

// Only the fields needed to interpret the passive snapshot.
export interface DnsHealthGroup {
  name: string;
  status: string;
  upstreams: Array<{
    status: string;
    lastSuccessAt: number | null;
    lastFailureAt: number | null;
  }>;
}

export interface DnsHealthSnapshot {
  enabled: boolean;
  passive: boolean;
  status: string;
  groups: DnsHealthGroup[];
}
