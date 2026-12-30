import { classifyIpScope, isIpAllowed } from './config.ts';

export type IpIntelCategory =
  | 'loopback'
  | 'private_lan'
  | 'cgnat'
  | 'documentation'
  | 'tor_exit'
  | 'cloud_hosting'
  | 'cdn_edge'
  | 'scanner_vps'
  | 'public_isp'
  | 'local';

export interface IpIntelResult {
  category: IpIntelCategory;
  label: string;
}

const TOR_EXIT_CIDRS = [
  '185.220.100.0/22',
  '199.249.230.0/24',
  '192.42.116.0/22',
  '176.10.99.0/24',
  '109.70.100.0/24',
];

const SCANNER_VPS_CIDRS = [
  '45.155.205.0/24',
  '45.134.26.0/24',
  '91.240.118.0/24',
  '45.148.10.0/24',
  '193.142.146.0/24',
];

const CDN_EDGE_CIDRS = [
  '104.16.0.0/12',
  '172.64.0.0/13',
  '173.245.48.0/20',
  '103.21.244.0/22',
  '103.22.200.0/22',
];

const CLOUD_HOSTING_CIDRS = [
  '3.0.0.0/8',
  '13.32.0.0/12',
  '18.0.0.0/8',
  '34.64.0.0/10',
  '35.184.0.0/13',
  '52.0.0.0/11',
  '54.0.0.0/8',
  '138.68.0.0/16',
  '159.65.0.0/16',
  '167.99.0.0/16',
];

/**
 * Classifies an IP address completely offline against built-in ASN/Tor/Cloud prefix tables
 * and RFC scope ranges with zero network requests.
 */
export function classifyIpIntelligence(ip: string): IpIntelResult {
  const scope = classifyIpScope(ip);
  if (scope === 'local') return { category: 'local', label: 'Local Host' };
  if (scope === 'loopback') return { category: 'loopback', label: 'Loopback' };
  if (scope === 'private_lan') return { category: 'private_lan', label: 'Private LAN' };
  if (scope === 'cgnat') return { category: 'cgnat', label: 'Carrier NAT' };
  if (scope === 'documentation') return { category: 'documentation', label: 'RFC Doc / Sim Range' };

  if (isIpAllowed(ip, TOR_EXIT_CIDRS)) {
    return { category: 'tor_exit', label: 'Tor Exit Relay' };
  }
  if (isIpAllowed(ip, SCANNER_VPS_CIDRS)) {
    return { category: 'scanner_vps', label: 'High-Risk VPS / Scanner Net' };
  }
  if (isIpAllowed(ip, CDN_EDGE_CIDRS)) {
    return { category: 'cdn_edge', label: 'Cloudflare / CDN Edge' };
  }
  if (isIpAllowed(ip, CLOUD_HOSTING_CIDRS)) {
    return { category: 'cloud_hosting', label: 'Cloud Compute / VPS' };
  }

  return { category: 'public_isp', label: 'Public ISP Network' };
}
