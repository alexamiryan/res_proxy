// Data model shared with the Android app. Field names, enum values and defaults mirror
// android/app/src/main/java/dev/resproxy/data/Models.kt so backups move between platforms unchanged.
// See shared/FORMAT.md before changing anything here.

import { normalizeMatches } from './rules'

/** What a provider sells: rotating residential pools, static ISP IPs, dedicated mobile modems. */
export type ProxyType = 'RESIDENTIAL' | 'ISP' | 'MOBILE'
export const PROXY_TYPES: ProxyType[] = ['RESIDENTIAL', 'ISP', 'MOBILE']
export const PROXY_TYPE_LABEL: Record<ProxyType, string> = { RESIDENTIAL: 'Residential', ISP: 'ISP (static)', MOBILE: 'Mobile' }

export type Provider = 'IPROYAL' | 'GEONODE' | 'MOBILEPROXY' | 'GENERIC'

/** What each provider supports. One table, so the UI and the tunnel never hard-code provider lists. */
export interface ProviderInfo {
  label: string
  /** Proxy types the app supports for this provider (first = default). */
  types: ProxyType[]
  /** Residential targeting by country / state / city. */
  locations: boolean
  /** Which API credentials the provider takes (labels for its settings page). */
  api: { apiToken?: string; apiToken2?: string; dashboardLogin?: boolean }
  /** The provider's API lists the account's ISP / mobile proxies ("Refresh from provider"). */
  importsProxies: boolean
  /** Where the user finds the API credentials and what they're used for. */
  hint: string
}

export const PROVIDER_INFO: Record<Provider, ProviderInfo> = {
  IPROYAL: {
    label: 'IPRoyal', types: ['RESIDENTIAL', 'ISP', 'MOBILE'], locations: true,
    api: { apiToken: 'Residential API token', apiToken2: 'Main API token (ISP expiry dates)' }, importsProxies: false,
    hint: 'Both optional. Residential API token (dashboard → Residential → API): city list and traffic left. Main API token (dashboard → Settings → API): ISP / mobile expiry dates.',
  },
  GEONODE: {
    label: 'Geonode', types: ['RESIDENTIAL', 'ISP'], locations: true,
    api: { dashboardLogin: true }, importsProxies: false,
    hint: 'Optional: location list and traffic left. Without it the proxy login is tried.',
  },
  MOBILEPROXY: {
    label: 'mobileproxy.space', types: ['MOBILE'], locations: false,
    api: { apiToken: 'API token' }, importsProxies: true,
    hint: 'mobileproxy.space → API. With the token the app imports your proxies and shows their expiry and your balance.',
  },
  GENERIC: {
    label: 'Custom', types: ['RESIDENTIAL'], locations: false, api: {}, importsProxies: false,
    hint: 'Any SOCKS5 / HTTP proxy; credentials are sent exactly as entered.',
  },
}
export const PROVIDERS = Object.keys(PROVIDER_INFO) as Provider[]
export const PROVIDER_LABEL = Object.fromEntries(PROVIDERS.map((p) => [p, PROVIDER_INFO[p].label])) as Record<Provider, string>

export type Protocol = 'SOCKS5' | 'HTTP'
export type TunnelMode = 'FULL' | 'PROXY_ONLY'
export type SplitMode = 'ALL' | 'ONLY_SELECTED' | 'EXCEPT_SELECTED'
export type Verdict = 'UNKNOWN' | 'CLEAN' | 'SUSPICIOUS' | 'BAD'
export const SEVERITY: Record<Verdict, number> = { UNKNOWN: -1, CLEAN: 0, SUSPICIOUS: 1, BAD: 2 }

/**
 * One fixed proxy endpoint: a static ISP IP or a dedicated mobile modem. Credentials are used verbatim.
 * Ports 0 = that protocol isn't offered. rotateUrl: a mobile proxy's change-IP link. expiresAt: epoch ms (0 = unknown).
 * remoteId: the provider's id when it came from its API (a refresh updates these and keeps hand-added ones).
 */
export interface StaticProxy {
  id: string
  type: ProxyType
  name: string
  host: string
  httpPort: number
  socksPort: number
  username: string
  password: string
  country: string
  rotateUrl: string
  expiresAt: number
  remoteId: string
}

/**
 * Provider login. username / password: the residential proxy login. apiToken: IPRoyal residential API or the
 * mobileproxy.space API; apiToken2: IPRoyal main API (ISP / mobile orders); apiLogin / apiPassword: Geonode
 * dashboard. proxies: ISP and mobile proxies.
 */
export interface Account {
  provider: Provider
  username: string
  password: string
  apiToken: string
  apiLogin: string
  apiPassword: string
  apiToken2: string
  proxies: StaticProxy[]
}

export interface Location {
  country: string
  countryName: string
  state: string
  stateName: string
  city: string
  cityName: string
}

export interface Gateway { host: string; port: number }

export const MAX_LIFETIME_MINUTES = 7 * 1440

export interface ConnectionSettings {
  protocol: Protocol
  sticky: boolean
  lifetimeMinutes: number
  gateways: Partial<Record<Provider, Gateway>>
  /** Android only (kept for round trips). */
  tunnelMode: TunnelMode
  splitMode: SplitMode
  apps: string[]
  /** Split tunnelling by site, used by the Chrome extension. */
  siteSplitMode: SplitMode
  sites: string[]
}

export interface SavedSession { id: string; createdAt: number; lifetimeMinutes: number }

/** Tailnet membership of the Android and iOS apps (kept for round trips; the extension doesn't use it). */
export interface TailnetSettings {
  enabled: boolean
  hostname: string
  controlUrl: string
  acceptInbound: boolean
  loopbackPorts: number[]
  acceptRoutes: boolean
  /** Android's control RPC (off by default). */
  controlRpc: boolean
}

export interface AppSettings {
  schema: number
  provider: Provider
  location: Location
  sessionId: string
  connection: ConnectionSettings
  killSwitch: boolean
  autoConnect: boolean
  wasConnected: boolean
  recheckOnConnect: boolean
  autoRotate: boolean
  rotateThreshold: Verdict
  maxRotations: number
  healthIntervalSec: number
  savedLocations: Partial<Record<Provider, Location>>
  chainEnabled: boolean
  vpnExit: string
  bypassLan: boolean
  sessions: Record<string, SavedSession>
  tailnet: TailnetSettings
  /** Which of the provider's products is used; ISP / mobile pick one of the account's proxies (proxyId). */
  proxyType: ProxyType
  proxyId: string
  /** Types whose IP the app never changes on its own; New IP / picking another IP asks twice. */
  keepIp: ProxyType[]
  /** Notify when traffic left drops below lowTrafficMb (MiB) or a proxy / plan expires within lowDays. */
  balanceAlerts: boolean
  lowTrafficMb: number
  lowDays: number
  /** Saved chains (never empty), the one in use, site rules and what a bad proxy IP does. Chrome only stores them
   *  (round trips); the legacy fields above mirror the active chain. See shared/FORMAT.md → Chains. */
  chains: Chain[]
  activeChain: string
  rules: Rule[]
  badIpAction: BadIpAction
  dnsServers: DnsServer[]
  /** DNS of chains set to DEFAULT: AUTO, TAILNET or CUSTOM. */
  dns: ChainDns
  /** Unknown fields from newer app versions are kept so they survive an import/export round trip. */
  [extra: string]: unknown
}

export interface ApiKeys {
  abuseIpDb: string
  ipqs: string
  proxycheck: string
  ipapiIs: string
  scamalyticsUser: string
  scamalyticsKey: string
  /** The account's API host from the Scamalytics dashboard (`apiNN.scamalytics.com`); see scamalyticsApiHost. */
  scamalyticsHost: string
}

export interface VpnProfile { id: string; name: string; config: string }

export interface MullvadDevice {
  id: string
  name: string
  privateKey: string
  publicKey: string
  ipv4: string
  ipv6: string
}

/**
 * signedOut: signed out in this install, or its device was removed from the account (mullvad.net / another install).
 * Then nothing signs in again by itself (that would take a device slot): the user clicks Log in.
 */
export interface MullvadAccount { number: string; expiry: string; device: MullvadDevice | null; signedOut?: boolean }

export const SCHEMA = 5

export const emptyLocation = (): Location => ({ country: '', countryName: '', state: '', stateName: '', city: '', cityName: '' })

export const emptyAccount = (provider: Provider): Account =>
  ({ provider, username: '', password: '', apiToken: '', apiLogin: '', apiPassword: '', apiToken2: '', proxies: [] })

export const emptyStaticProxy = (type: ProxyType = 'ISP'): StaticProxy => ({
  id: randomId(8), type, name: '', host: '', httpPort: 0, socksPort: 0, username: '', password: '', country: '', rotateUrl: '', expiresAt: 0, remoteId: '',
})

export const staticLabel = (p: StaticProxy) => p.name.trim() || p.host

export const accountProxies = (a: Account | undefined, type: ProxyType): StaticProxy[] => (a?.proxies ?? []).filter((p) => p.type === type)

/** Whether [a] can connect with [type]. */
export function accountReady(a: Account | undefined, type: ProxyType): boolean {
  if (!a) return false
  return type === 'RESIDENTIAL' ? !!a.username.trim() : accountProxies(a, type).length > 0
}

/** The proxy types of [a] that can connect, in the provider's order. */
export const readyTypes = (a: Account | undefined): ProxyType[] => (a ? PROVIDER_INFO[a.provider].types.filter((t) => accountReady(a, t)) : [])

export const emptyApiKeys = (): ApiKeys =>
  ({ abuseIpDb: '', ipqs: '', proxycheck: '', ipapiIs: '', scamalyticsUser: '', scamalyticsKey: '', scamalyticsHost: '' })

export const defaultConnection = (): ConnectionSettings => ({
  protocol: 'SOCKS5',
  sticky: true,
  lifetimeMinutes: MAX_LIFETIME_MINUTES,
  gateways: {},
  tunnelMode: 'FULL',
  splitMode: 'ALL',
  apps: [],
  siteSplitMode: 'ALL',
  sites: [],
})

export const defaultTailnet = (): TailnetSettings =>
  ({ enabled: false, hostname: '', controlUrl: '', acceptInbound: true, loopbackPorts: [], acceptRoutes: true, controlRpc: false })

export const defaultSettings = (): AppSettings => normalizeChains({
  schema: SCHEMA,
  provider: 'IPROYAL',
  location: emptyLocation(),
  sessionId: '',
  connection: defaultConnection(),
  killSwitch: true,
  autoConnect: true,
  wasConnected: false,
  recheckOnConnect: true,
  autoRotate: true,
  rotateThreshold: 'SUSPICIOUS',
  maxRotations: 10,
  healthIntervalSec: 30,
  savedLocations: {},
  chainEnabled: false,
  vpnExit: '',
  bypassLan: true,
  sessions: {},
  tailnet: defaultTailnet(),
  proxyType: 'RESIDENTIAL',
  proxyId: '',
  keepIp: ['ISP'],
  balanceAlerts: true,
  lowTrafficMb: 1024,
  lowDays: 5,
  chains: [],
  activeChain: '',
  rules: [],
  badIpAction: 'BLOCK',
  dnsServers: [],
  dns: { mode: 'AUTO', servers: [] },
})

/** The proxy type in use: settings.proxyType when the provider offers it, else the provider's default. */
export function proxyTypeOf(s: AppSettings): ProxyType {
  const types = PROVIDER_INFO[s.provider].types
  return types.includes(s.proxyType) ? s.proxyType : types[0]
}

/** The selected ISP / mobile proxy of [account] (the first of the type when proxyId is gone), or null. */
export function selectedProxy(s: AppSettings, account: Account | undefined): StaticProxy | null {
  const type = proxyTypeOf(s)
  if (type === 'RESIDENTIAL') return null
  const list = accountProxies(account, type)
  return list.find((p) => p.id === s.proxyId) ?? list[0] ?? null
}

/** The current IP must not be changed by the app on its own (no auto-rotate, no dead-exit switch). */
export const ipLocked = (s: AppSettings) => s.keepIp.includes(proxyTypeOf(s))

export function locationLabel(l: Location): string {
  return [l.cityName, l.stateName, l.countryName].filter((s) => s.trim()).join(', ') || 'Any location'
}

// ---------- normalization (JSON from storage or a backup → typed values with defaults) ----------

type Obj = Record<string, unknown>
const isObj = (v: unknown): v is Obj => typeof v === 'object' && v !== null && !Array.isArray(v)
const str = (v: unknown, d = ''): string => (typeof v === 'string' ? v : d)
const num = (v: unknown, d: number): number => (typeof v === 'number' && Number.isFinite(v) ? Math.trunc(v) : d)
const bool = (v: unknown, d: boolean): boolean => (typeof v === 'boolean' ? v : d)
const oneOf = <T extends string>(v: unknown, all: readonly T[], d: T): T => (all.includes(v as T) ? (v as T) : d)
const strList = (v: unknown): string[] => (Array.isArray(v) ? [...new Set(v.filter((x): x is string => typeof x === 'string'))] : [])

const PROTOCOLS = ['SOCKS5', 'HTTP'] as const
const SPLITS = ['ALL', 'ONLY_SELECTED', 'EXCEPT_SELECTED'] as const
const VERDICTS = ['UNKNOWN', 'CLEAN', 'SUSPICIOUS', 'BAD'] as const
const STATIC_TYPES = ['ISP', 'MOBILE'] as const

export function normStaticProxy(v: unknown): StaticProxy | null {
  if (!isObj(v)) return null
  return {
    ...v,
    id: str(v.id) || randomId(8),
    type: oneOf(v.type, STATIC_TYPES, 'ISP'),
    name: str(v.name), host: str(v.host),
    httpPort: num(v.httpPort, 0), socksPort: num(v.socksPort, 0),
    username: str(v.username), password: str(v.password),
    country: str(v.country), rotateUrl: str(v.rotateUrl),
    expiresAt: num(v.expiresAt, 0), remoteId: str(v.remoteId),
  }
}

export function normLocation(v: unknown): Location {
  const o = isObj(v) ? v : {}
  return {
    country: str(o.country), countryName: str(o.countryName),
    state: str(o.state), stateName: str(o.stateName),
    city: str(o.city), cityName: str(o.cityName),
  }
}

export function normAccount(v: unknown): Account | null {
  if (!isObj(v)) return null
  return {
    provider: oneOf(v.provider, PROVIDERS, 'IPROYAL'),
    username: str(v.username), password: str(v.password),
    apiToken: str(v.apiToken), apiLogin: str(v.apiLogin), apiPassword: str(v.apiPassword),
    apiToken2: str(v.apiToken2),
    proxies: Array.isArray(v.proxies) ? v.proxies.map(normStaticProxy).filter((p): p is StaticProxy => p !== null) : [],
  }
}

export function normApiKeys(v: unknown): ApiKeys {
  const o = isObj(v) ? v : {}
  const d = emptyApiKeys()
  for (const k of Object.keys(d) as (keyof ApiKeys)[]) d[k] = str(o[k])
  return d
}

export function normVpnProfile(v: unknown): VpnProfile | null {
  if (!isObj(v)) return null
  const config = str(v.config)
  if (!config.trim()) return null
  return { id: str(v.id) || randomId(8), name: str(v.name), config }
}

function normConnection(v: unknown): ConnectionSettings {
  const o = isObj(v) ? v : {}
  const d = defaultConnection()
  const gateways: ConnectionSettings['gateways'] = {}
  if (isObj(o.gateways)) {
    for (const [k, g] of Object.entries(o.gateways)) {
      if (PROVIDERS.includes(k as Provider) && isObj(g)) gateways[k as Provider] = { host: str(g.host), port: num(g.port, 0) }
    }
  }
  return {
    ...(o as Partial<ConnectionSettings>),
    protocol: oneOf(o.protocol, PROTOCOLS, d.protocol),
    sticky: bool(o.sticky, d.sticky),
    lifetimeMinutes: num(o.lifetimeMinutes, d.lifetimeMinutes),
    gateways,
    tunnelMode: oneOf(o.tunnelMode, ['FULL', 'PROXY_ONLY'] as const, d.tunnelMode),
    splitMode: oneOf(o.splitMode, SPLITS, d.splitMode),
    apps: strList(o.apps),
    siteSplitMode: oneOf(o.siteSplitMode, SPLITS, d.siteSplitMode),
    sites: strList(o.sites),
  }
}

function normTailnet(v: unknown): TailnetSettings {
  const o = isObj(v) ? v : {}
  const d = defaultTailnet()
  const ports = Array.isArray(o.loopbackPorts)
    ? [...new Set(o.loopbackPorts.filter((p): p is number => typeof p === 'number' && Number.isInteger(p) && p > 0 && p < 65536))].sort((a, b) => a - b)
    : []
  return {
    ...(o as Partial<TailnetSettings>),
    enabled: bool(o.enabled, d.enabled),
    hostname: str(o.hostname),
    controlUrl: str(o.controlUrl),
    acceptInbound: bool(o.acceptInbound, d.acceptInbound),
    loopbackPorts: ports,
    acceptRoutes: bool(o.acceptRoutes, d.acceptRoutes),
    controlRpc: bool(o.controlRpc, d.controlRpc),
  }
}

/** Fills defaults and applies the same schema upgrades as Android's SettingsRepository. */
export function normSettings(v: unknown): AppSettings {
  const o = isObj(v) ? v : {}
  const d = defaultSettings()
  const savedLocations: AppSettings['savedLocations'] = {}
  if (isObj(o.savedLocations)) {
    for (const [k, l] of Object.entries(o.savedLocations)) if (PROVIDERS.includes(k as Provider)) savedLocations[k as Provider] = normLocation(l)
  }
  const sessions: Record<string, SavedSession> = {}
  if (isObj(o.sessions)) {
    for (const [k, s] of Object.entries(o.sessions)) {
      if (isObj(s) && typeof s.id === 'string') sessions[k] = { id: s.id, createdAt: num(s.createdAt, 0), lifetimeMinutes: num(s.lifetimeMinutes, 1) }
    }
  }
  let s: AppSettings = {
    ...o,
    schema: num(o.schema, 0),
    provider: oneOf(o.provider, PROVIDERS, d.provider),
    location: normLocation(o.location),
    sessionId: str(o.sessionId),
    connection: normConnection(o.connection),
    killSwitch: bool(o.killSwitch, d.killSwitch),
    autoConnect: bool(o.autoConnect, d.autoConnect),
    wasConnected: bool(o.wasConnected, d.wasConnected),
    recheckOnConnect: bool(o.recheckOnConnect, d.recheckOnConnect),
    autoRotate: bool(o.autoRotate, d.autoRotate),
    rotateThreshold: oneOf(o.rotateThreshold, VERDICTS, d.rotateThreshold),
    maxRotations: num(o.maxRotations, d.maxRotations),
    healthIntervalSec: num(o.healthIntervalSec, d.healthIntervalSec),
    savedLocations,
    chainEnabled: bool(o.chainEnabled, d.chainEnabled),
    vpnExit: str(o.vpnExit),
    bypassLan: bool(o.bypassLan, d.bypassLan),
    sessions,
    tailnet: normTailnet(o.tailnet),
    proxyType: oneOf(o.proxyType, PROXY_TYPES, d.proxyType),
    proxyId: str(o.proxyId),
    // Missing = default; an explicit empty list stays empty.
    keepIp: Array.isArray(o.keepIp) ? PROXY_TYPES.filter((t) => (o.keepIp as unknown[]).includes(t)) : d.keepIp,
    balanceAlerts: bool(o.balanceAlerts, d.balanceAlerts),
    lowTrafficMb: num(o.lowTrafficMb, d.lowTrafficMb),
    lowDays: num(o.lowDays, d.lowDays),
    chains: num(o.schema, 0) >= 4 && Array.isArray(o.chains) ? o.chains.map(normChain) : [],
    activeChain: str(o.activeChain),
    rules: Array.isArray(o.rules) ? o.rules.map(normRule) : [],
    badIpAction: oneOf(o.badIpAction, BAD_IP_ACTIONS, 'BLOCK'),
    dnsServers: Array.isArray(o.dnsServers) ? o.dnsServers.filter(isObj).map((x) => ({ id: str(x.id) || randomId(8), name: str(x.name), address: str(x.address).trim() })) : [],
    dns: (() => { const g = normDns(o.dns, 'AUTO'); return g.mode === 'DEFAULT' ? { ...g, mode: 'AUTO' as const } : g })(),
  }
  // A missing object (fresh install) is already current; only stored/imported data is upgraded.
  if (!isObj(v)) return d
  if (s.schema < 2) s = { ...s, killSwitch: true, autoConnect: true, autoRotate: true, rotateThreshold: 'SUSPICIOUS', maxRotations: 10 }
  if (s.schema < 3 && s.connection.lifetimeMinutes === 1440) s = { ...s, connection: { ...s.connection, lifetimeMinutes: MAX_LIFETIME_MINUTES } }
  // The old 3-day default becomes 5; another number the user picked is kept.
  if (s.schema < 5 && s.lowDays === 3) s = { ...s, lowDays: 5 }
  return normalizeChains({ ...s, schema: Math.max(s.schema, SCHEMA) })
}

// ---------- chains and rules (shared/FORMAT.md → Chains, Rules) ----------

export type HopKind = 'EXIT' | 'VPN' | 'PROXY'
export const HOP_KINDS: readonly HopKind[] = ['EXIT', 'VPN', 'PROXY']
export type BadIpAction = 'BLOCK' | 'WARN'
export const BAD_IP_ACTIONS: readonly BadIpAction[] = ['BLOCK', 'WARN']

export interface Hop {
  kind: HopKind
  exitNode: string
  exitNodeName: string
  vpn: string
  provider: Provider
  proxyType: ProxyType
  proxyId: string
  location: Location
}

/** `DEFAULT` = the settings' `dns` (chains only). `servers`: DnsServer ids or literal addresses. */
export interface ChainDns { mode: 'DEFAULT' | 'AUTO' | 'TAILNET' | 'CUSTOM'; servers: string[] }
/** A saved DNS server: `https://…` (DoH), `tls://host[:port]` (DoT) or an IP / ip:port (DNS over TCP). */
export interface DnsServer { id: string; name: string; address: string }

const normDns = (v: unknown, fallback: ChainDns['mode']): ChainDns => {
  const o = isObj(v) ? v : {}
  return { mode: o.mode === 'AUTO' || o.mode === 'CUSTOM' || o.mode === 'DEFAULT' || o.mode === 'TAILNET' ? o.mode : fallback, servers: [...new Set(strList(o.servers))] }
}
/** `badIpAction` is '' and `tailnet` null only before normalizeChains fills in the settings-wide values. `tailnet`: the
 *  tailnet runs while this chain is active (always with an exit node hop; Android / iOS only, stored here). */
export interface Chain { id: string; name: string; hops: Hop[]; dns: ChainDns; badIpAction: BadIpAction | ''; tailnet: boolean | null }
export interface Rule { id: string; name: string; enabled: boolean; match: string[]; target: string }

export const hop = (kind: HopKind, f: Partial<Hop> = {}): Hop => ({
  kind, exitNode: '', exitNodeName: '', vpn: '', provider: 'IPROYAL', proxyType: 'RESIDENTIAL', proxyId: '', location: emptyLocation(), ...f,
})

/** Each kind once, nothing after a proxy. */
export function validHops(hops: Hop[]): Hop[] {
  const out: Hop[] = []
  const seen = new Set<HopKind>()
  for (const h of hops) {
    if (seen.has(h.kind)) continue
    seen.add(h.kind)
    out.push(h)
    if (h.kind === 'PROXY') break
  }
  return out
}

function normHop(v: unknown): Hop | undefined {
  if (!isObj(v) || !HOP_KINDS.includes(v.kind as HopKind)) return undefined
  return hop(v.kind as HopKind, {
    exitNode: str(v.exitNode), exitNodeName: str(v.exitNodeName), vpn: str(v.vpn),
    provider: oneOf(v.provider, PROVIDERS, 'IPROYAL'), proxyType: oneOf(v.proxyType, PROXY_TYPES, 'RESIDENTIAL'),
    proxyId: str(v.proxyId), location: normLocation(v.location),
  })
}

export function normChain(v: unknown): Chain {
  const o = isObj(v) ? v : {}
  const dns = isObj(o.dns) ? o.dns : {}
  return {
    id: str(o.id) || randomId(8),
    name: str(o.name),
    hops: validHops((Array.isArray(o.hops) ? o.hops : []).map(normHop).filter((h): h is Hop => h !== undefined)),
    dns: normDns(dns, 'DEFAULT'),
    badIpAction: o.badIpAction === 'WARN' || o.badIpAction === 'BLOCK' ? o.badIpAction : '',
    tailnet: typeof o.tailnet === 'boolean' ? o.tailnet : null,
  }
}

/** The tailnet is on in this chain: switched on, or needed by its exit node hop. */
export const usesTailnet = (c: Chain): boolean => c.tailnet === true || c.hops.some((h) => h.kind === 'EXIT')

/** The tailnet node runs: the active chain has it on, or a site rule sends traffic to a chain that does. */
export const tailnetNeeded = (s: AppSettings): boolean => usesTailnet(activeChainOf(s))
  || s.rules.some((r) => r.enabled && r.match.length > 0 && s.chains.some((c) => c.id === r.target && usesTailnet(c)))

/** Traffic goes through a bad IP with a warning; exits without a proxy always only warn. */
export const warnOnly = (c: Chain): boolean => c.badIpAction === 'WARN' || c.hops[c.hops.length - 1]?.kind !== 'PROXY'

export function normRule(v: unknown): Rule {
  const o = isObj(v) ? v : {}
  return {
    id: str(o.id) || randomId(8),
    name: str(o.name),
    enabled: bool(o.enabled, true),
    // Same entries the phone apps keep (shared/FORMAT.md → Rules, normalizeMatch); invalid ones are dropped.
    match: normalizeMatches(strList(o.match)),
    target: str(o.target, 'DIRECT') || 'DIRECT',
  }
}

/**
 * Why Chrome can't run the active chain, or null when it can. The extension builds only [VPN?, PROXY]: an exit node
 * hop (tailnet), a direct chain or a VPN without a proxy run only in the phone apps. Connecting anyway would flatten
 * the chain to a bare proxy, which then sees the real IP.
 */
export function chromeChainProblem(s: AppSettings): string | null {
  const c = activeChainOf(s)
  const kinds = c.hops.map((h) => h.kind).join(',')
  if (kinds === 'PROXY' || kinds === 'VPN,PROXY') return null
  const name = c.name ? `“${c.name}”` : 'The active chain'
  const why = c.hops.some((h) => h.kind === 'EXIT') ? 'goes through a tailnet exit node'
    : c.hops.length === 0 ? 'is a direct connection' : 'has no proxy'
  return `${name} ${why}, which only the phone apps can use. Choose a chain with a proxy in the popup, then connect again.`
}

/** The chain the legacy fields describe: VPN (when chained) then the proxy. */
export function legacyChain(s: AppSettings): Chain {
  const hops: Hop[] = []
  if (s.chainEnabled && s.vpnExit !== '') hops.push(hop('VPN', { vpn: s.vpnExit }))
  hops.push(hop('PROXY', { provider: s.provider, proxyType: s.proxyType, proxyId: s.proxyId, location: s.location }))
  return { id: 'main', name: 'My chain', hops, dns: { mode: 'DEFAULT', servers: [] }, badIpAction: '', tailnet: null }
}

export const activeChainOf = (s: AppSettings): Chain => s.chains.find((c) => c.id === s.activeChain) ?? s.chains[0] ?? legacyChain(s)

/** Never without a chain, a valid activeChain, legacy fields mirroring it. */
export function normalizeChains(s: AppSettings): AppSettings {
  const seen = new Set<string>()
  let chains = s.chains.filter((c) => !seen.has(c.id) && seen.add(c.id))
  if (chains.length === 0) chains = [legacyChain(s)]
  chains = chains.map((c) => (c.badIpAction === '' ? { ...c, badIpAction: s.badIpAction } : c))
  chains = chains.map((c) => ({ ...c, tailnet: c.hops.some((h) => h.kind === 'EXIT') || (c.tailnet ?? s.tailnet.enabled) }))
  const activeChain = chains.some((c) => c.id === s.activeChain) ? s.activeChain : chains[0].id
  return mirrorLegacy({ ...s, chains, activeChain })
}

/** Active chain → legacy fields. */
export function mirrorLegacy(s: AppSettings): AppSettings {
  const c = activeChainOf(s)
  const p = c.hops.find((h) => h.kind === 'PROXY')
  const v = c.hops.find((h) => h.kind === 'VPN')
  let out: AppSettings = { ...s, chainEnabled: v !== undefined, vpnExit: v ? v.vpn : s.vpnExit }
  if (p) out = { ...out, provider: p.provider, proxyType: p.proxyType, proxyId: p.proxyId, location: p.location }
  return { ...out, tailnet: { ...out.tailnet, enabled: tailnetNeeded(out) } }
}

/** A save: legacy edits go into the active chain unless the chains themselves changed, then mirror. */
export function reconcile(before: AppSettings, s: AppSettings): AppSettings {
  const chainsChanged = JSON.stringify(s.chains) !== JSON.stringify(before.chains) || s.activeChain !== before.activeChain
  if (!chainsChanged) {
    const i = s.chains.findIndex((c) => c.id === s.activeChain)
    if (i >= 0) {
      let hops = [...s.chains[i].hops]
      const pi = hops.findIndex((h) => h.kind === 'PROXY')
      if (pi >= 0 && (s.provider !== before.provider || s.proxyType !== before.proxyType || s.proxyId !== before.proxyId
          || JSON.stringify(s.location) !== JSON.stringify(before.location))) {
        hops[pi] = hop('PROXY', { provider: s.provider, proxyType: s.proxyType, proxyId: s.proxyId, location: s.location })
      }
      if (s.chainEnabled !== before.chainEnabled || s.vpnExit !== before.vpnExit) {
        hops = hops.filter((h) => h.kind !== 'VPN')
        if (s.chainEnabled && s.vpnExit !== '') {
          const at = hops.findIndex((h) => h.kind === 'PROXY')
          hops.splice(at < 0 ? hops.length : at, 0, hop('VPN', { vpn: s.vpnExit }))
        }
      }
      const chains = [...s.chains]
      // The tailnet switch turns it on or off in the active chain.
      const tailnet = s.tailnet.enabled !== before.tailnet.enabled ? s.tailnet.enabled : chains[i].tailnet
      chains[i] = { ...chains[i], hops: validHops(hops), tailnet }
      s = { ...s, chains }
    }
  }
  const out = normalizeChains(s)
  // Another residential place (chain switch, edited hop, import): its own remembered session, never the old place's.
  const moved = proxyTypeOf(out) === 'RESIDENTIAL' && (sessionKey(out) !== sessionKey(before) || proxyTypeOf(before) !== 'RESIDENTIAL')
  return moved ? restoreSession(out) : out
}

// ---------- sticky sessions per provider + location ----------

/** Lifetime the provider actually applies (Geonode caps sticky sessions at 24 h). */
export function effectiveLifetime(s: AppSettings): number {
  return clamp(s.connection.lifetimeMinutes, 1, s.provider === 'GEONODE' ? 1440 : MAX_LIFETIME_MINUTES)
}

export function sessionKey(s: AppSettings): string {
  return [s.provider, s.location.country, s.location.state, s.location.city].join('|')
}

/** A minute of margin so a session the provider is about to drop is never reused. */
export const sessionExpired = (x: SavedSession, now: number) => now >= x.createdAt + (x.lifetimeMinutes - 1) * 60_000

/** Sets sessionId and remembers it for the current provider + location. */
export function withSession(s: AppSettings, id: string, now = Date.now()): AppSettings {
  const key = sessionKey(s)
  const prev = s.sessions[key]
  const same = prev && prev.id === id && !sessionExpired(prev, now) ? prev : null
  const kept: Record<string, SavedSession> = {}
  for (const [k, v] of Object.entries(s.sessions)) if (k !== key && !sessionExpired(v, now)) kept[k] = v
  if (id) kept[key] = same ?? { id, createdAt: now, lifetimeMinutes: effectiveLifetime(s) }
  return { ...s, sessionId: id, sessions: kept }
}

/** Picks up the remembered session for the current provider + location, or none (a new one gets made). */
export function restoreSession(s: AppSettings, now = Date.now()): AppSettings {
  const x = s.sessions[sessionKey(s)]
  return { ...s, sessionId: x && !sessionExpired(x, now) ? x.id : '' }
}

// ---------- VPN exit selection ----------

export type VpnExit = { kind: 'wg'; id: string } | { kind: 'mullvad'; code: string }

export function parseVpnExit(s: string): VpnExit | null {
  if (s.startsWith('wg:')) return { kind: 'wg', id: s.slice(3) }
  if (s.startsWith('mullvad:')) return { kind: 'mullvad', code: s.slice(8) }
  return null
}
export const vpnExitImported = (id: string) => `wg:${id}`
export const vpnExitMullvad = (code: string) => `mullvad:${code}`

// ---------- helpers ----------

export function clamp(v: number, lo: number, hi: number) { return Math.min(hi, Math.max(lo, v)) }

export function randomId(len: number, alphabet = 'abcdefghijklmnopqrstuvwxyz0123456789'): string {
  const out: string[] = []
  const buf = new Uint8Array(len * 2)
  while (out.length < len) {
    crypto.getRandomValues(buf)
    for (const b of buf) {
      // Rejection sampling keeps the distribution uniform.
      if (b < 256 - (256 % alphabet.length) && out.length < len) out.push(alphabet[b % alphabet.length])
    }
  }
  return out.join('')
}
