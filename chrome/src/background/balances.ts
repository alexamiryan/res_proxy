// Provider balances (traffic left, plan / proxy expiry, money) and low-balance notifications. Fetched about hourly
// (alarm "balances") and on demand from the options page. Balances and the set of shown alerts live in
// chrome.storage.local (`balances`, `balanceAlerted`): not secret, not in backups. Proxy expiry dates found on the
// way are written into the (encrypted) accounts.

import { type Account, type Provider, PROVIDER_LABEL } from '../core/models'
import { geonodeAuth } from '../core/locations'
import {
  type Balance, GEONODE_USAGE_URL, IPROYAL_ME_URL, IPROYAL_ORDERS_URL, ProviderApiError, applyOrderExpiry, dueAlerts, hasBalanceApi,
  mergeRemote, mobileproxyUrl, nextAlerts, parseGeonodeTrafficLeft, parseIpRoyalMe, parseIpRoyalOrders, parseMobileproxyBalance,
  parseMobileproxyList, soonestOrder,
} from '../core/providers'
import { notify } from './browser'
import { log } from './log'
import { loadSecrets, loadSettings, updateSecrets } from './store'

export type Balances = Partial<Record<Provider, Balance>>
type ApiFetch = (url: string, init?: RequestInit) => Promise<Response>

export const BALANCE_ALARM = 'balances'
const MAX_AGE_MS = 55 * 60_000
/** On-demand refreshes closer together than this reuse the last answer (mobileproxy.space allows one per 5 s). */
const MIN_GAP_MS = 10_000

export async function loadBalances(): Promise<Balances> {
  const { balances } = await chrome.storage.local.get('balances')
  return (balances ?? {}) as Balances
}

const inflight = new Map<Provider, Promise<Balance>>()

/** Refreshes every provider with API access (stale ones only unless [force]), then shows due alerts. */
export async function refreshBalances(apiFetch: ApiFetch, force: boolean): Promise<Balances> {
  const secrets = await loadSecrets()
  const prev = await loadBalances()
  const next: Balances = {}
  await Promise.all((Object.values(secrets.accounts) as Account[]).filter(hasBalanceApi).map(async (a) => {
    const old = prev[a.provider]
    const age = old ? Date.now() - old.fetchedAt : Infinity
    if (old && age < (force ? MIN_GAP_MS : MAX_AGE_MS)) { next[a.provider] = old; return }
    let p = inflight.get(a.provider)
    if (!p) {
      p = fetchBalance(apiFetch, a, old).finally(() => inflight.delete(a.provider))
      inflight.set(a.provider, p)
    }
    next[a.provider] = await p
  }))
  await chrome.storage.local.set({ balances: next })
  await checkAlerts(next)
  return next
}

/** Notifies once per low condition; a condition that's no longer due (value recovered) is re-armed. */
export async function checkAlerts(balances?: Balances) {
  const [s, secrets, b, { balanceAlerted }] = await Promise.all([
    loadSettings(), loadSecrets(), balances ? Promise.resolve(balances) : loadBalances(), chrome.storage.local.get('balanceAlerted'),
  ])
  const { show, notified } = nextAlerts(dueAlerts(s, secrets.accounts, b, Date.now()), (balanceAlerted ?? []) as string[])
  for (const a of show) notify(a.title, a.text)
  await chrome.storage.local.set({ balanceAlerted: notified })
}

async function apiText(apiFetch: ApiFetch, provider: Provider, url: string, headers: Record<string, string>): Promise<string> {
  const r = await apiFetch(url, { headers: { Accept: 'application/json', ...headers } })
  const body = await r.text()
  if (r.status === 401 || r.status === 403) throw new ProviderApiError(`${PROVIDER_LABEL[provider]} rejected the API credentials (Settings → Providers)`)
  if (!r.ok && !body.trimStart().startsWith('{')) throw new ProviderApiError(`${PROVIDER_LABEL[provider]} API error ${r.status}`)
  return body
}

/**
 * One provider's figures. A part that fails keeps its earlier value and sets `error`, so a failed fetch never looks
 * like a recovery (which would re-arm an alert).
 */
async function fetchBalance(apiFetch: ApiFetch, a: Account, old: Balance | undefined): Promise<Balance> {
  const b: Balance = { ...old, provider: a.provider, fetchedAt: Date.now(), error: undefined }
  const errors: string[] = []
  const part = async (f: () => Promise<void>) => {
    try { await f() } catch (e) { errors.push((e as Error).message || 'failed') }
  }
  if (a.provider === 'IPROYAL') {
    if (a.apiToken.trim()) {
      await part(async () => {
        b.trafficLeftBytes = parseIpRoyalMe(await apiText(apiFetch, a.provider, IPROYAL_ME_URL, { Authorization: `Bearer ${a.apiToken.trim()}` })).trafficLeftBytes
      })
    }
    if (a.apiToken2.trim()) {
      await part(async () => {
        const orders = parseIpRoyalOrders(await apiText(apiFetch, a.provider, IPROYAL_ORDERS_URL, { 'X-Access-Token': a.apiToken2.trim() }))
        b.ispExpiry = soonestOrder(orders, 'ISP') || undefined
        b.mobileExpiry = soonestOrder(orders, 'MOBILE') || undefined
        await updateProxies(a.provider, (list) => applyOrderExpiry(list, orders))
      })
    }
  } else if (a.provider === 'GEONODE') {
    const auth = geonodeAuth(a)
    if (auth) {
      await part(async () => {
        const basic = btoa(String.fromCharCode(...new TextEncoder().encode(`${auth[0]}:${auth[1]}`)))
        b.trafficLeftBytes = parseGeonodeTrafficLeft(await apiText(apiFetch, a.provider, GEONODE_USAGE_URL, { Authorization: `Basic ${basic}` }))
      })
    }
  } else if (a.provider === 'MOBILEPROXY') {
    const auth = { Authorization: `Bearer ${a.apiToken.trim()}` }
    await part(async () => {
      b.money = parseMobileproxyBalance(await apiText(apiFetch, a.provider, mobileproxyUrl('get_balance'), auth))
      b.currency = 'RUB'
    })
    await part(async () => {
      const list = parseMobileproxyList(await apiText(apiFetch, a.provider, mobileproxyUrl('get_my_proxy'), auth))
      const exp = list.map((p) => p.expiresAt).filter((t) => t > 0)
      b.mobileExpiry = exp.length ? Math.min(...exp) : undefined
      // Hourly: only the expiry of proxies already imported ("Refresh from provider" imports new ones).
      await updateProxies(a.provider, (cur) => {
        let changed = false
        const out = cur.map((p) => {
          const f = p.remoteId ? list.find((x) => x.remoteId === p.remoteId) : undefined
          if (!f || f.expiresAt === p.expiresAt) return p
          changed = true
          return { ...p, expiresAt: f.expiresAt }
        })
        return changed ? out : null
      })
    })
  }
  if (errors.length) {
    b.error = errors.join('; ')
    log.warn(`${PROVIDER_LABEL[a.provider]} balance:`, b.error)
  }
  return b
}

/** Rewrites an account's proxy list in the worker (never from a page's stale copy); [fn] returns null for no change. */
async function updateProxies(provider: Provider, fn: (list: Account['proxies']) => Account['proxies'] | null) {
  const cur = (await loadSecrets()).accounts[provider]
  if (!cur || !fn(cur.proxies)) return
  await updateSecrets((x) => {
    const a = x.accounts[provider]
    const list = a ? fn(a.proxies) : null
    return a && list ? { ...x, accounts: { ...x.accounts, [provider]: { ...a, proxies: list } } } : x
  })
}

/** mobileproxy.space "Refresh from provider": imports the account's proxies (updates / replaces imported ones, keeps hand-added). */
export async function importProxies(apiFetch: ApiFetch, provider: Provider): Promise<number> {
  const a = (await loadSecrets()).accounts[provider]
  if (provider !== 'MOBILEPROXY') throw new Error(`${PROVIDER_LABEL[provider]} can't list proxies`)
  if (!a?.apiToken.trim()) throw new Error('Enter your mobileproxy.space API token first')
  const list = parseMobileproxyList(await apiText(apiFetch, provider, mobileproxyUrl('get_my_proxy'), { Authorization: `Bearer ${a.apiToken.trim()}` }))
  await updateSecrets((x) => {
    const cur = x.accounts[provider]
    return cur ? { ...x, accounts: { ...x.accounts, [provider]: { ...cur, proxies: mergeRemote(cur.proxies, list) } } } : x
  })
  log.info(`imported ${list.length} proxies from ${PROVIDER_LABEL[provider]}`)
  return list.length
}
