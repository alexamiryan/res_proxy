// ISP / mobile proxy lists and provider account APIs (balances, expiry, proxy import). Shared vectors:
// shared/test-vectors/providers.json. See shared/FORMAT.md "Account", "Rotation" and "Balances".

import {
  type Account, type AppSettings, type Provider, type ProxyType, type StaticProxy, PROVIDER_LABEL, PROXY_TYPE_LABEL, emptyStaticProxy,
  staticLabel,
} from './models'
import { geonodeAuth } from './locations'
import { isIPv6, isIp } from './net'

// ---------- pasted proxy lists ----------

const IPROYAL_ISP_HTTP = 12323
const IPROYAL_ISP_SOCKS = 12324

interface Line { host: string; port: number; username: string; password: string; scheme: 'SOCKS5' | 'HTTP' | null }

const PORT = /^\d{1,5}$/

/** Percent-decodes a URL's user or password; a `%` that isn't an escape is kept as typed. */
function dec(s: string): string {
  try { return decodeURIComponent(s) } catch { return s }
}

/** `host:port` or `[v6]:port`. */
function hostPort(s: string): { host: string; port: number } | null {
  if (s.startsWith('[')) {
    const m = /^\[([^\]]+)\]:(\d{1,5})$/.exec(s)
    return m && isIPv6(m[1]) ? { host: m[1], port: +m[2] } : null
  }
  const c = s.split(':')
  return c.length === 2 && c[0] && !/[@\s/]/.test(c[0]) && PORT.test(c[1]) ? { host: c[0], port: +c[1] } : null
}

/** A host as it appears in a pasted line: an IP, or a name with a dot. */
const looksLikeHost = (s: string) => isIp(s) || (s.includes('.') && /^[a-z0-9.-]+$/i.test(s) && !/^[\d.]+$/.test(s))

function parseLine(t: string): Line | null {
  const url = /^(socks5h?|socks|https?):\/\/(\S+?)\/?$/i.exec(t)
  if (url) {
    let rest = url[2]
    let username = '', password = ''
    // The password may contain `@`: the host starts after the last one.
    const at = rest.lastIndexOf('@')
    if (at >= 0) {
      const cred = rest.slice(0, at)
      rest = rest.slice(at + 1)
      const c = cred.indexOf(':')
      if (c < 0) return null
      username = dec(cred.slice(0, c)); password = dec(cred.slice(c + 1))
    }
    const hp = hostPort(rest)
    return hp ? { scheme: url[1].toLowerCase().startsWith('socks') ? 'SOCKS5' : 'HTTP', username, password, ...hp } : null
  }
  const at = t.lastIndexOf('@')
  if (at > 0) {
    const cred = t.slice(0, at)
    const c = cred.indexOf(':')
    const hp = hostPort(t.slice(at + 1))
    return c > 0 && hp ? { scheme: null, username: cred.slice(0, c), password: cred.slice(c + 1), ...hp } : null
  }
  if (t.startsWith('[')) {
    // [v6]:port[:user:pass]
    const m = /^\[([^\]]+)\]:(\d{1,5})(?::([^:]*):(.*))?$/.exec(t)
    if (!m || !isIPv6(m[1])) return null
    return { scheme: null, host: m[1], port: +m[2], username: m[3] ?? '', password: m[4] ?? '' }
  }
  const c = t.split(':')
  if (c.length >= 4 && c[0] && PORT.test(c[1])) {
    // user:pass:host:port: the first field isn't a host, the third is, and the last is a port.
    if (c.length === 4 && PORT.test(c[3]) && !looksLikeHost(c[0]) && looksLikeHost(c[2])) {
      return { scheme: null, host: c[2], port: +c[3], username: c[0], password: c[1] }
    }
    return { scheme: null, host: c[0], port: +c[1], username: c[2], password: c.slice(3).join(':') }
  }
  if (c.length === 2 && c[0] && PORT.test(c[1])) return { scheme: null, host: c[0], port: +c[1], username: '', password: '' }
  return null
}

const dedupeKey = (p: StaticProxy) => [p.host.toLowerCase(), p.httpPort, p.socksPort, p.username].join('|')

/**
 * One proxy per line: `host:port:user:pass`, `user:pass@host:port`, `socks5://` / `http://user:pass@host:port`; an
 * `http(s)://…` URL after whitespace is the change-IP link. A plain port is HTTP unless the scheme says SOCKS5
 * (IPRoyal ISP: 12323 HTTP ↔ 12324 SOCKS5, the other port filled in). Blank lines, `#` comments and lines that
 * aren't a proxy are skipped; duplicates (same host, ports and username) are merged.
 */
/**
 * A CSV row from a dashboard export (`host,port,user,pass[,link]`, `,` `;` or tab, quotes stripped) as a
 * `host:port:user:pass [link]` line; any other line is returned as it is (a header row then isn't a proxy).
 */
export function csvToLine(line: string): string {
  if (!/[,;\t]/.test(line)) return line
  const f = line.split(/[,;\t]/).map((x) => x.trim().replace(/^"(.*)"$/, '$1').trim())
  if (f.length < 4 || !/^\d+$/.test(f[1])) return line
  const link = f.slice(4).find((x) => /^https?:\/\//i.test(x))
  return `${f[0]}:${f[1]}:${f[2]}:${f[3]}` + (link ? ` ${link}` : '')
}

export function parseProxyList(text: string, provider: Provider, type: ProxyType): StaticProxy[] {
  const out: StaticProxy[] = []
  const seen = new Map<string, StaticProxy>()
  for (const raw of text.split(/\r?\n/)) {
    const line = csvToLine(raw.trim())
    if (!line || line.startsWith('#')) continue
    const [main, ...rest] = line.split(/\s+/)
    const l = parseLine(main)
    if (!l || l.port < 1 || l.port > 65535) continue
    const rotateUrl = rest.find((x) => /^https?:\/\/\S+$/i.test(x)) ?? ''
    let httpPort = 0, socksPort = 0
    if (l.scheme === 'SOCKS5') socksPort = l.port
    else httpPort = l.port
    if (provider === 'IPROYAL' && type === 'ISP') {
      if (!l.scheme && l.port === IPROYAL_ISP_SOCKS) { socksPort = IPROYAL_ISP_SOCKS; httpPort = 0 }
      if (httpPort === IPROYAL_ISP_HTTP && !socksPort) socksPort = IPROYAL_ISP_SOCKS
      if (socksPort === IPROYAL_ISP_SOCKS && !httpPort) httpPort = IPROYAL_ISP_HTTP
    }
    const p: StaticProxy = { ...emptyStaticProxy(type), host: l.host, httpPort, socksPort, username: l.username, password: l.password, rotateUrl }
    const dup = seen.get(dedupeKey(p))
    if (dup) {
      if (!dup.rotateUrl) dup.rotateUrl = p.rotateUrl
      continue
    }
    seen.set(dedupeKey(p), p)
    out.push(p)
  }
  return out
}

/**
 * Adds pasted proxies to an account's list. One that's already there (same host, ports and username) keeps its id,
 * name and expiry and takes the new password / change-IP link.
 */
export function mergePasted(existing: StaticProxy[], pasted: StaticProxy[]): StaticProxy[] {
  const out = [...existing]
  for (const p of pasted) {
    const i = out.findIndex((x) => x.type === p.type && dedupeKey(x) === dedupeKey(p))
    if (i < 0) out.push(p)
    else out[i] = { ...out[i], password: p.password, rotateUrl: p.rotateUrl || out[i].rotateUrl }
  }
  return out
}

/**
 * A refresh from the provider's API: entries with a remoteId are updated (keeping their local id, so the selection
 * stays) or dropped when the provider no longer lists them; entries added by hand are kept.
 */
export function mergeRemote(existing: StaticProxy[], fetched: StaticProxy[]): StaticProxy[] {
  const byRemote = new Map(fetched.map((p) => [p.remoteId, p]))
  const out: StaticProxy[] = []
  for (const x of existing) {
    if (!x.remoteId) { out.push(x); continue }
    const f = byRemote.get(x.remoteId)
    if (!f) continue
    out.push({ ...f, id: x.id, country: f.country || x.country })
    byRemote.delete(x.remoteId)
  }
  return [...out, ...byRemote.values()]
}

// ---------- provider APIs ----------

export class ProviderApiError extends Error {}

export const IPROYAL_ME_URL = 'https://resi-api.iproyal.com/v1/me'
/** IPRoyal's ISP orders (product 9 = ISP; the API requires product_id and page although its docs say optional). */
export const IPROYAL_ORDERS_URL = 'https://apid.iproyal.com/v1/reseller/orders?product_id=9&page=1&per_page=100&status=confirmed'
export const GEONODE_USAGE_URL = 'https://monitor.geonode.com/monitor-light/proxies'
export const mobileproxyUrl = (command: string) => `https://mpsapi.com/api.html?command=${encodeURIComponent(command)}`

type J = Record<string, unknown>
const isObj = (v: unknown): v is J => typeof v === 'object' && v !== null && !Array.isArray(v)
const text = (v: unknown) => (typeof v === 'string' ? v : typeof v === 'number' ? String(v) : '')
const int = (v: unknown) => { const n = Number(text(v)); return Number.isFinite(n) ? Math.trunc(n) : 0 }
const float = (v: unknown): number | undefined => { const n = Number(text(v)); return text(v) && Number.isFinite(n) ? n : undefined }

/** `YYYY-MM-DD HH:MM:SS` in the zone UTC+[offsetHours] → epoch ms; 0 when empty or not a date. */
export function parseZonedDate(s: string, offsetHours: number): number {
  const m = /^(\d{4})-(\d{2})-(\d{2})(?:[ T](\d{2}):(\d{2})(?::(\d{2}))?)?/.exec(s.trim())
  if (!m) return 0
  return Date.UTC(+m[1], +m[2] - 1, +m[3], +(m[4] ?? 0), +(m[5] ?? 0), +(m[6] ?? 0)) - offsetHours * 3600_000
}

const GB = 1e9

/** IPRoyal residential `GET /v1/me`: `available_traffic` in GB → bytes left. */
export function parseIpRoyalMe(body: string): { trafficLeftBytes: number } {
  const o = JSON.parse(body) as unknown
  const gb = isObj(o) ? float(o.available_traffic) : undefined
  if (gb === undefined) throw new ProviderApiError('IPRoyal returned no traffic figure')
  return { trafficLeftBytes: Math.round(gb * GB) }
}

export interface IpRoyalOrder { id: string; type: 'ISP' | 'MOBILE'; expiresAt: number; hosts: string[]; location: string }

/** IPRoyal main API orders: product type, expiry (UTC) and the proxies' hosts. */
export function parseIpRoyalOrders(body: string): IpRoyalOrder[] {
  const o = JSON.parse(body) as unknown
  const data = isObj(o) && Array.isArray(o.data) ? o.data.filter(isObj) : null
  if (!data) throw new ProviderApiError(isObj(o) && typeof o.message === 'string' ? o.message : 'IPRoyal returned no orders')
  return data.map((d) => {
    const product = text(d.product_name).toLowerCase()
    const pd = isObj(d.proxy_data) ? d.proxy_data : {}
    const hosts = (Array.isArray(pd.proxies) ? pd.proxies : []).map((p) =>
      typeof p === 'string' ? p.trim().split(':')[0] : isObj(p) ? text(p.ip) || text(p.host) : '').filter(Boolean)
    return {
      id: text(d.id),
      type: product.includes('mobile') || product.includes('4g') ? 'MOBILE' : 'ISP',
      expiresAt: parseZonedDate(text(d.expire_date), 0),
      hosts,
      location: text(d.location),
    }
  })
}

/** Gives each proxy whose host appears in an order that order's expiry. Returns null when nothing changed. */
export function applyOrderExpiry(proxies: StaticProxy[], orders: IpRoyalOrder[]): StaticProxy[] | null {
  let changed = false
  const out = proxies.map((p) => {
    const o = orders.find((x) => x.expiresAt > 0 && x.hosts.includes(p.host.trim()))
    if (!o || o.expiresAt === p.expiresAt) return p
    changed = true
    return { ...p, expiresAt: o.expiresAt }
  })
  return changed ? out : null
}

/** The soonest expiry of the orders of [type] (0 = none). */
export function soonestOrder(orders: IpRoyalOrder[], type: 'ISP' | 'MOBILE'): number {
  const t = orders.filter((o) => o.type === type && o.expiresAt > 0).map((o) => o.expiresAt)
  return t.length ? Math.min(...t) : 0
}

/** mobileproxy.space answers errors with HTTP 200 and `{"status":"err","message":…}`. */
function mpsBody(body: string): unknown {
  const o = JSON.parse(body) as unknown
  if (isObj(o) && o.status === 'err') throw new ProviderApiError(text(o.message) || 'mobileproxy.space returned an error')
  return o
}

/** mobileproxy.space `get_my_proxy`: each entry becomes a MOBILE proxy with remoteId = proxy_id (expiry in UTC+3). */
export function parseMobileproxyList(body: string): StaticProxy[] {
  const o = mpsBody(body)
  if (!Array.isArray(o)) throw new ProviderApiError('mobileproxy.space returned no proxy list')
  return o.filter(isObj).map((x) => ({
    ...emptyStaticProxy('MOBILE'),
    name: text(x.proxy_comment).trim() || [text(x.proxy_geo), text(x.proxy_operator)].map((s) => s.trim()).filter(Boolean).join(' · '),
    host: text(x.proxy_hostname).trim() || text(x.proxy_host_ip).trim(),
    httpPort: int(x.proxy_http_port),
    socksPort: int(x.proxy_socks5_port),
    username: text(x.proxy_login),
    password: text(x.proxy_pass),
    rotateUrl: text(x.proxy_change_ip_url).trim(),
    expiresAt: parseZonedDate(text(x.proxy_exp), 3),
    remoteId: text(x.proxy_id),
  })).filter((p) => p.host)
}

/** mobileproxy.space `get_balance` → account balance (RUB). */
export function parseMobileproxyBalance(body: string): number {
  const o = mpsBody(body)
  const b = isObj(o) ? float(o.balance) : undefined
  if (b === undefined) throw new ProviderApiError('mobileproxy.space returned no balance')
  return b
}

/** Geonode `monitor-light/proxies`: traffic left and bought in bytes; left = bought (`totalBandwidthInGB`, GB = 1e9) minus used (`default`, bytes). */
export function parseGeonodeTraffic(body: string): { left: number; total: number } {
  const o = JSON.parse(body) as J
  const d = (((o?.data as J | undefined)?.bandwidth as J | undefined)?.data as J | undefined)
  const used = float(d?.default)
  const totalGb = float(d?.totalBandwidthInGB)
  if (used === undefined || totalGb === undefined) throw new ProviderApiError('Geonode returned no traffic figure')
  return { left: Math.max(0, Math.round(totalGb * GB - used)), total: Math.round(totalGb * GB) }
}

/** Adds `format=json` to mobileproxy.space's change-IP link (it answers HTML otherwise). */
/**
 * IPRoyal's API rotation (`https://apid.iproyal.com/v1/reseller/orders/4g/rotate-ip/{key}`): a POST with the main API
 * token. Only that exact host, over https, with that path: the token never goes anywhere else.
 */
export function isIpRoyalRotate(url: string): boolean {
  try {
    const u = new URL(url.trim())
    return u.protocol === 'https:' && u.hostname === 'apid.iproyal.com' && (u.port === '' || u.port === '443')
      && u.username === '' && u.password === '' && u.pathname.startsWith('/v1/reseller/orders/4g/rotate-ip/')
  } catch {
    return false
  }
}

export function rotateRequestUrl(url: string): string {
  try {
    const u = new URL(url.trim())
    if (u.hostname === 'changeip.mobileproxy.space' && !u.searchParams.has('format')) u.searchParams.set('format', 'json')
    return u.toString()
  } catch {
    return url.trim()
  }
}

// ---------- balances and alerts ----------

/** What a provider's API says about the account. Kept in chrome.storage.local (not secret, not in backups). */
export interface Balance {
  provider: Provider
  trafficLeftBytes?: number
  /** Traffic bought, where the provider says (Geonode): the 5% alert needs it. */
  trafficTotalBytes?: number
  money?: number
  currency?: string
  /** Soonest ISP / mobile plan expiry (epoch ms) from the provider's orders. */
  ispExpiry?: number
  mobileExpiry?: number
  fetchedAt: number
  /** The last fetch failed; the figures above are from an earlier one. */
  error?: string
}

/** Whether the provider's API can tell anything about [a]. */
/**
 * What a provider's API answers depend on: everything of the account but its proxy list. Compared in memory only (it
 * holds the credentials: never stored, never logged) to tell whether an answer still belongs to the saved account.
 */
export function apiIdentity(a: Account | undefined): string {
  if (!a) return ''
  return [a.provider, a.username, a.password, a.apiToken, a.apiLogin, a.apiPassword, a.apiToken2].join('\u0001')
}

export function hasBalanceApi(a: Account | undefined): boolean {
  if (!a) return false
  if (a.provider === 'IPROYAL') return !!(a.apiToken.trim() || a.apiToken2.trim())
  if (a.provider === 'MOBILEPROXY') return !!a.apiToken.trim()
  if (a.provider === 'GEONODE') return geonodeAuth(a) !== null
  return false
}

export interface Alert { key: string; title: string; text: string }

const MIB = 1024 * 1024
/** Alert when less than this share of the traffic bought is left. */
const LOW_TRAFFIC_PERCENT = 5
const DAY = 86_400_000

const fmtGb = (bytes: number) => `${(bytes / GB).toFixed(bytes < 10 * GB ? 2 : 1)} GB`
const inDays = (at: number, now: number) => {
  if (at <= now) return 'has expired'
  const d = Math.floor((at - now) / DAY)
  return d === 0 ? 'expires today' : d === 1 ? 'expires tomorrow' : `expires in ${d} days`
}

/**
 * Conditions that are low right now: traffic left below lowTrafficMb or 5% of the traffic bought (only the lowest
 * limit crossed, so passing both at once is one notification), or a proxy / plan of a type expiring within
 * lowDays (one per provider and type, the soonest). Keys carry no values, so the same condition keeps its key.
 */
export function dueAlerts(s: AppSettings, accounts: Partial<Record<Provider, Account>>, balances: Partial<Record<Provider, Balance>>, now: number): Alert[] {
  if (!s.balanceAlerts) return []
  const out: Alert[] = []
  for (const provider of Object.keys(accounts) as Provider[]) {
    const a = accounts[provider]
    if (!a) continue
    const b = balances[provider]
    const name = PROVIDER_LABEL[provider]
    if (b?.trafficLeftBytes !== undefined) {
      const left = b.trafficLeftBytes
      const total = b.trafficTotalBytes ?? 0
      const low = s.lowTrafficMb * MIB
      const pct = (total / 100) * LOW_TRAFFIC_PERCENT
      if (left < pct && !(left < low && low <= pct)) {
        out.push({ key: `traffic5:${provider}`, title: `${name}: less than ${LOW_TRAFFIC_PERCENT}% traffic left`, text: `${fmtGb(left)} of ${fmtGb(total)} left. Top up to keep the proxy working.` })
      } else if (left < low) {
        out.push({ key: `traffic:${provider}`, title: `${name}: traffic running low`, text: `${fmtGb(left)} left. Top up to keep the proxy working.` })
      }
    }
    for (const type of ['ISP', 'MOBILE'] as const) {
      const mine = a.proxies.filter((p) => p.type === type && p.expiresAt > 0)
      const plan = type === 'ISP' ? b?.ispExpiry : b?.mobileExpiry
      const cands: { at: number; what: string }[] = mine.map((p) => ({ at: p.expiresAt, what: `${PROXY_TYPE_LABEL[type]} proxy ${staticLabel(p)}` }))
      if (plan && a.proxies.every((p) => p.type !== type || p.expiresAt === 0)) cands.push({ at: plan, what: `${PROXY_TYPE_LABEL[type]} plan` })
      if (!cands.length) continue
      const soon = cands.reduce((x, y) => (y.at < x.at ? y : x))
      if (soon.at - now < s.lowDays * DAY) {
        out.push({ key: `expiry:${provider}:${type}`, title: `${name}: ${PROXY_TYPE_LABEL[type]} expiring`, text: `${soon.what} ${inDays(soon.at, now)}. Renew it with ${name}.` })
      }
    }
  }
  return out
}

/** Alerts to show now (due and not shown yet) and the keys to remember; a key that's no longer due is re-armed. */
export function nextAlerts(due: Alert[], notified: string[]): { show: Alert[]; notified: string[] } {
  const was = new Set(notified)
  return { show: due.filter((a) => !was.has(a.key)), notified: due.map((a) => a.key) }
}

/** What to do when a static proxy's expiry ([expiresAt], 0 = unknown) is missing for lack of IPRoyal's Main API token; '' otherwise. */
export function expiryHint(a: Account | undefined, expiresAt: number): string {
  return a?.provider === 'IPROYAL' && !a.apiToken2.trim() && !expiresAt
    ? 'Expiry unknown: add the Main API token in Settings → Providers → IPRoyal' : ''
}

/** One line for the UI, e.g. "32.6 GB left · ISP until 20 Apr · 1500 RUB". */
export function balanceSummary(b: Balance | undefined): string {
  if (!b) return ''
  const parts: string[] = []
  if (b.trafficLeftBytes !== undefined) parts.push(`${fmtGb(b.trafficLeftBytes)} left`)
  if (b.ispExpiry) parts.push(`ISP until ${fmtDate(b.ispExpiry)}`)
  if (b.mobileExpiry) parts.push(`mobile until ${fmtDate(b.mobileExpiry)}`)
  if (b.money !== undefined) parts.push(`${b.money.toFixed(2)} ${b.currency ?? ''}`.trim())
  return parts.join(' · ')
}

export function fmtDate(ms: number): string {
  return new Date(ms).toLocaleDateString(undefined, { day: 'numeric', month: 'short', year: 'numeric' })
}
