export type AppRoute = 'overview' | 'live' | 'threats' | 'intel' | 'firewall' | 'rules';

export interface RouteMeta {
  id: AppRoute;
  label: string;
  path: string;
  title: string;
}

export const APP_ROUTES: RouteMeta[] = [
  { id: 'overview', label: 'Overview', path: '/', title: 'LogSentinel | System Threat Assessment' },
  { id: 'live', label: 'Live', path: '/live', title: 'Live Telemetry & Sockets | LogSentinel' },
  { id: 'threats', label: 'Threats', path: '/threats', title: 'Threat Hunter & Forensics | LogSentinel' },
  { id: 'intel', label: 'Intel', path: '/intel', title: 'IP & IOC Intelligence | LogSentinel' },
  { id: 'firewall', label: 'Firewall', path: '/firewall', title: 'Remediation & Reports | LogSentinel' },
  { id: 'rules', label: 'Rules', path: '/rules', title: 'Detection Engineering | LogSentinel' },
];

function normalizeBaseUrl(): string {
  const base = import.meta.env.BASE_URL || '/';
  return base.endsWith('/') ? base : `${base}/`;
}

export function resolveRouteFromLocation(pathname = window.location.pathname): AppRoute {
  const base = normalizeBaseUrl();
  let rel = pathname;
  if (base !== '/' && pathname.startsWith(base.slice(0, -1))) {
    rel = pathname.slice(base.length - 1);
  }
  const clean = rel.replace(/\/index\.html$/, '').replace(/\/+$/, '') || '/';
  if (clean === '/live') return 'live';
  if (clean === '/threats') return 'threats';
  if (clean === '/intel') return 'intel';
  if (clean === '/firewall') return 'firewall';
  if (clean === '/rules') return 'rules';
  return 'overview';
}

export function hrefForRoute(route: AppRoute): string {
  const base = normalizeBaseUrl();
  if (route === 'overview') return base;
  return `${base}${route}`;
}

export function pushRouteHistory(route: AppRoute): void {
  if (typeof window === 'undefined') return;
  const target = hrefForRoute(route);
  const currentPath = window.location.pathname + window.location.search;
  const search = window.location.search;
  const nextUrl = search ? `${target}${search}` : target;
  if (currentPath !== nextUrl) {
    window.history.pushState({ route }, '', nextUrl);
  }
  const meta = APP_ROUTES.find((r) => r.id === route);
  if (meta) {
    document.title = meta.title;
  }
}
