import { classifyIpScope, isValidIpLiteral } from './config.ts';
import { classifyIpIntelligence } from './ipIntel.ts';

export interface LiveIpIntelRecord {
  ip: string;
  fetchedAtIso: string;
  provenance: 'local_agent' | 'browser_direct' | 'offline_only';
  offlineScope: string;
  offlineIntel: string;
  isPrivateOrReserved: boolean;
  ptrHostnames: string[];
  shodan: {
    status: 'ok' | 'not_found' | 'skipped_private' | 'unavailable';
    ports: number[];
    cpes: string[];
    hostnames: string[];
    tags: string[];
    vulns: string[];
    detail?: string;
  };
  rdap: {
    status: 'ok' | 'skipped_private' | 'unavailable';
    name?: string;
    country?: string;
    cidr?: string;
    handle?: string;
    detail?: string;
  };
}

const sessionIntelCache = new Map<string, LiveIpIntelRecord>();

export function getCachedLiveIntel(ip: string): LiveIpIntelRecord | undefined {
  return sessionIntelCache.get(ip);
}

/**
 * Enriches an IP using ONLY real external lookups (Shodan InternetDB, RDAP Registry, DNS PTR)
 * via the local collector agent when connected or opt-in direct HTTPS calls in browser mode.
 * Never fabricates ASN, port, or CVE data when offline or rate-limited.
 */
export async function fetchLiveIpIntelligence(
  ip: string,
  agentBaseUrl: string | null
): Promise<LiveIpIntelRecord> {
  if (!isValidIpLiteral(ip)) {
    throw new Error('Invalid IPv4 or IPv6 literal.');
  }

  const cached = sessionIntelCache.get(ip);
  if (cached) return cached;

  const scope = classifyIpScope(ip);
  const offlineIntel = classifyIpIntelligence(ip).label;
  if (scope !== 'public') {
    const rec: LiveIpIntelRecord = {
      ip,
      fetchedAtIso: new Date().toISOString(),
      provenance: 'offline_only',
      offlineScope: scope,
      offlineIntel,
      isPrivateOrReserved: true,
      ptrHostnames: [],
      shodan: {
        status: 'skipped_private',
        ports: [],
        cpes: [],
        hostnames: [],
        tags: [],
        vulns: [],
        detail: 'Skipped external lookup for non-public / RFC-reserved address.',
      },
      rdap: {
        status: 'skipped_private',
        detail: 'Private or reserved IP resolved locally.',
      },
    };
    sessionIntelCache.set(ip, rec);
    return rec;
  }

  if (agentBaseUrl !== null) {
    const prefix = agentBaseUrl === '' ? '' : agentBaseUrl.replace(/\/$/, '');
    try {
      const resp = await fetch(`${prefix}/api/intel/${encodeURIComponent(ip)}`, {
        signal: AbortSignal.timeout(5500),
      });
      if (resp.ok) {
        const data = (await resp.json()) as Omit<LiveIpIntelRecord, 'provenance'>;
        const rec: LiveIpIntelRecord = {
          ...data,
          provenance: 'local_agent',
        };
        sessionIntelCache.set(ip, rec);
        return rec;
      }
    } catch {
      // Fall through to direct opt-in browser lookup
    }
  }

  const [shodanRes, rdapRes, ptrRes] = await Promise.allSettled([
    fetch(`https://internetdb.shodan.io/${encodeURIComponent(ip)}`, {
      signal: AbortSignal.timeout(4000),
    }),
    fetch(`https://rdap.org/ip/${encodeURIComponent(ip)}`, {
      signal: AbortSignal.timeout(4500),
    }),
    queryDohPtr(ip),
  ]);

  let shodan: LiveIpIntelRecord['shodan'] = {
    status: 'unavailable',
    ports: [],
    cpes: [],
    hostnames: [],
    tags: [],
    vulns: [],
    detail: 'Shodan InternetDB unreachable from browser or timed out.',
  };
  if (shodanRes.status === 'fulfilled') {
    if (shodanRes.value.status === 404) {
      shodan = {
        status: 'not_found',
        ports: [],
        cpes: [],
        hostnames: [],
        tags: [],
        vulns: [],
        detail: 'No open ports or CVEs recorded in Shodan InternetDB.',
      };
    } else if (shodanRes.value.ok) {
      const data = (await shodanRes.value.json()) as Record<string, unknown>;
      shodan = {
        status: 'ok',
        ports: Array.isArray(data.ports) ? data.ports.map(Number) : [],
        cpes: Array.isArray(data.cpes) ? data.cpes.map(String) : [],
        hostnames: Array.isArray(data.hostnames) ? data.hostnames.map(String) : [],
        tags: Array.isArray(data.tags) ? data.tags.map(String) : [],
        vulns: Array.isArray(data.vulns) ? data.vulns.map(String) : [],
      };
    }
  }

  let rdap: LiveIpIntelRecord['rdap'] = {
    status: 'unavailable',
    detail: 'RDAP registry lookup unreachable or blocked.',
  };
  if (rdapRes.status === 'fulfilled' && rdapRes.value.ok) {
    const data = (await rdapRes.value.json()) as Record<string, unknown>;
    rdap = {
      status: 'ok',
      name: typeof data.name === 'string' ? data.name : undefined,
      country: typeof data.country === 'string' ? data.country : undefined,
      cidr:
        typeof data.startAddress === 'string' && typeof data.endAddress === 'string'
          ? `${data.startAddress} - ${data.endAddress}`
          : undefined,
      handle: typeof data.handle === 'string' ? data.handle : undefined,
    };
  }

  const ptrHostnames = ptrRes.status === 'fulfilled' ? ptrRes.value : [];

  const rec: LiveIpIntelRecord = {
    ip,
    fetchedAtIso: new Date().toISOString(),
    provenance: 'browser_direct',
    offlineScope: scope,
    offlineIntel,
    isPrivateOrReserved: false,
    ptrHostnames,
    shodan,
    rdap,
  };
  sessionIntelCache.set(ip, rec);
  return rec;
}

async function queryDohPtr(ip: string): Promise<string[]> {
  let arpa = '';
  if (ip.includes('.')) {
    arpa = `${ip.split('.').reverse().join('.')}.in-addr.arpa`;
  } else {
    return [];
  }
  const resp = await fetch(
    `https://dns.google/resolve?name=${encodeURIComponent(arpa)}&type=PTR`,
    { signal: AbortSignal.timeout(3500) }
  );
  if (!resp.ok) return [];
  const data = (await resp.json()) as {
    Answer?: Array<{ data?: string }>;
  };
  return (data.Answer ?? [])
    .map((a) => String(a.data ?? '').replace(/\.$/, ''))
    .filter(Boolean)
    .slice(0, 6);
}
