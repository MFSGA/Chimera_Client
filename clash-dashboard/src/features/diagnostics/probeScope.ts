// The controller supplies all choices. Only these fields may return in a POST.
export interface Selector { group: string; current: string; revision: string }
export interface Chain { name: string; kind: 'dialer' | 'relay'; hops: string[]; revision: string; selector?: Selector }
export interface Service { id: string; host: string; path: string; expectedStatus: string; allowDirect: boolean }
export interface Scope { selector?: Selector; chain?: Chain }
export interface Catalog extends Scope {
  groups?: string[];
  groupsTruncated?: boolean;
  chains?: string[];
  chainsTruncated?: boolean;
  services?: Service[];
}

const encoder = new TextEncoder();
// A read-only Smart label never goes back into a URL or a probe request.
export function validDisplayName(v: unknown): v is string {
  return typeof v === 'string' && !!v.trim() && !/\p{Cc}/u.test(v);
}

export function validName(v: unknown): v is string {
  return validDisplayName(v) && v.length <= 256 && encoder.encode(v).length <= 256;
}

export function uniqueNames(values: unknown, max: number): values is string[] {
  return Array.isArray(values) && values.length <= max && new Set(values).size === values.length
    && values.every(validName);
}

function revision(value: unknown): value is string {
  return typeof value === 'string' && value.length <= 1364 && /^\d{1,20}(?:\.\d{1,20}){0,64}$/.test(value);
}

function selector(value: unknown): value is Selector {
  const v = value as Selector;
  return validName(v?.group) && validName(v.current) && revision(v.revision);
}

function chain(value: unknown): value is Chain {
  const v = value as Chain;
  return validName(v?.name) && revision(v.revision) && uniqueNames(v.hops, 4) && v.hops.length >= 2
    && (v.kind === 'relay' || (v.kind === 'dialer' && v.hops.length === 2 && v.hops[1] === v.name))
    && (v.selector === undefined || (selector(v.selector) && v.selector.group === v.hops[0]
      && v.selector.current !== 'DIRECT' && !v.hops.includes(v.selector.current)));
}

function service(value: unknown): value is Service {
  const v = value as Service;
  return typeof v?.id === 'string' && /^[a-zA-Z0-9_-]{1,48}$/.test(v.id)
    && typeof v.host === 'string' && v.host.length <= 253 && v.host.includes('.')
    && v.host.split('.').every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))
    && /[a-z]/.test(v.host.split('.').at(-1)!)
    && typeof v.path === 'string' && /^\/[A-Za-z0-9_~./-]{0,191}$/.test(v.path) && !v.path.includes('//')
    && v.path.split('/').every(piece => piece !== '.' && piece !== '..')
    && typeof v.expectedStatus === 'string' && /^[\d ,/-]{1,96}$/.test(v.expectedStatus)
    && v.expectedStatus.split(/[,/]/).every(piece => {
      const bounds = piece.split('-').map(Number);
      return bounds.length <= 2 && bounds.every(n => n >= 200 && n <= 599) && bounds[0] <= bounds.at(-1)!;
    }) && typeof v.allowDirect === 'boolean';
}

export function validCatalog(v: Catalog, proxies: string[]) {
  if (v.groups !== undefined && !uniqueNames(v.groups, 128)) return false;
  if (v.chains !== undefined && !uniqueNames(v.chains, 128)) return false;
  if (v.groupsTruncated !== undefined && typeof v.groupsTruncated !== 'boolean') return false;
  if (v.chainsTruncated !== undefined && typeof v.chainsTruncated !== 'boolean') return false;
  if (v.services !== undefined && (!Array.isArray(v.services) || v.services.length > 8
    || !v.services.every(service) || new Set(v.services.map(s => s.id)).size !== v.services.length)) return false;
  if (v.chain !== undefined) {
    if (!chain(v.chain) || v.selector !== undefined || !v.chains?.includes(v.chain.name)) return false;
    const c = v.chain;
    return c.selector ? c.selector.current === proxies[0] && !proxies.some(p => c.hops.includes(p))
      : proxies.length === 1 && c.hops[0] === proxies[0];
  }
  return v.selector === undefined || (selector(v.selector) && !!v.groups?.includes(v.selector.group)
    && !proxies.includes('DIRECT') && (v.selector.current === 'DIRECT' || v.selector.current === proxies[0]));
}

function copySelector({ group, current, revision }: Selector): Selector {
  return { group, current, revision };
}

export function copyScope(scope: Scope): Scope {
  if (scope.selector) return { selector: copySelector(scope.selector) };
  if (!scope.chain) return {};
  const { name, kind, hops, revision, selector } = scope.chain;
  return { chain: { name, kind, hops: [...hops], revision, ...(selector && { selector: copySelector(selector) }) } };
}

export function sameScope(a: Scope, b: Scope) {
  if (a.selector !== undefined && (!selector(a.selector) || a.chain !== undefined)) return false;
  if (a.chain !== undefined && !chain(a.chain)) return false;
  return JSON.stringify(copyScope(a)) === JSON.stringify(copyScope(b));
}

export function currentMember(scope: Scope) {
  return scope.selector?.current ?? scope.chain?.selector?.current ?? scope.chain?.hops[0];
}

export function validSelection(scope: Scope, names: string[], profile?: Service) {
  if (!uniqueNames(names, scope.chain ? 2 : 3)) return false;
  const current = currentMember(scope);
  if (current && current !== 'DIRECT' && names[0] !== current) return false;
  if (scope.selector && names.length < (current === 'DIRECT' ? 1 : 2)) return false;
  return !profile || profile.allowDirect || (names.length > 0 && current !== 'DIRECT');
}

export function scopeKey(scope: Scope) {
  return scope.chain ? 'chain/' + scope.chain.name : scope.selector ? 'group/' + scope.selector.group : '';
}

export function optionsPath(instance: string, key: string) {
  const params = new URLSearchParams({ instanceId: instance });
  if (key) params.set(key.startsWith('chain/') ? 'chain' : 'group', key.slice(6));
  return '/diagnostics/probes?' + params.toString();
}
