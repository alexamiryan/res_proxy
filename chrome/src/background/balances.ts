// Provider balances (traffic left, plan / proxy expiry, money) and low-balance notifications. Fetched about every 30 min
// (alarm "balances") and on demand from the options page. Balances and the set of shown alerts live in
// chrome.storage.local (`balances`, `balanceAlerted`): not secret, not in backups. Proxy expiry dates found on the
// way are written into the (encrypted) accounts.

import { type Account, type Provider, PROVIDER_LABEL } from '../core/models'
import { geonodeAuth } from '../core/locations'
import {
  type Balance, GEONODE_USAGE_URL, IPROYAL_ME_URL, IPROYAL_ORDERS_URL, ProviderApiError, apiIdentity, applyOrderExpiry, dueAlerts, hasBalanceApi,
  mergeRemote, mobileproxyUrl, nextAlerts, parseGeonodeTraffic, parseIpRoyalMe, parseIpRoyalOrders, parseMobileproxyBalance,
  parseMobileproxyList, soonestOrder,
} from '../core/providers'
import { notify } from './browser'
import { log } from './log'
import { loadSecrets, loadSettings, updateSecrets } from './store'

export type Balances = Partial<Record<Provider, Balance>>
type ApiFetch = (url: string, init?: RequestInit) => Promise<Response>

export const BALANCE_ALARM = 'balances'
export const BALANCE_PERIOD_MIN = 30
const MAX_AGE_MS = 25 * 60_000
/** After a failed fetch. */
const RETRY_MS = 2 * 60_000
/** On-demand refreshes closer together than this reuse the last answer (mobileproxy.space allows one per 5 s). */
const MIN_GAP_MS = 10_000

export async function loadBalances(): Promise<Balances> {
  const { balances } = await chrome.storage.local.get('balances')
  return (balances ?? {}) as Balances
}

/** Fetches under way, each for the account (its [apiIdentity]) it was started with. */
const inflight = new Map<Provider, { id: string; p: Promise<Balance> }>()

/**
 * Refreshes every provider with API access (stale ones only unless [force]), then shows due alerts. An answer is only
 * kept for the account it was fetched with: when the account was edited or replaced meanwhile (another login, a
 * backup import), the figures saved for the provider stay as they are (the new account's, or none).
 */
export async function refreshBalances(apiFetch: ApiFetch, force: boolean): Promise<Balances> {
  const secrets = await loadSecrets()
  const prev = await loadBalances()
  const got: Balances = {}
  const ids: Partial<Record<Provider, string>> = {}
  await Promise.all((Object.values(secrets.accounts) as Account[]).filter(hasBalanceApi).map(async (a) => {
    const id = apiIdentity(a)
    ids[a.provider] = id
    const old = prev[a.provider]
    const age = old ? Date.now() - old.fetchedAt : Infinity
    if (old && age < (force ? MIN_GAP_MS : old.error ? RETRY_MS : MAX_AGE_MS)) { got[a.provider] = old; return }
    let f = inflight.get(a.provider)
    if (!f || f.id !== id) {
      const p = fetchBalance(apiFetch, a, old).finally(() => { if (inflight.get(a.provider)?.p === p) inflight.delete(a.provider) })
      f = { id, p }
      inflight.set(a.provider, f)
    }
    got[a.provider] = await f.p
  }))
  // The accounts and the saved figures as they are now, not as they were when the fetches started.
  const [now, cur] = await Promise.all([loadSecrets(), loadBalances()])
  const next: Balances = {}
  for (const a of (Object.values(now.accounts) as Account[]).filter(hasBalanceApi)) {
    const mine = ids[a.provider] === apiIdentity(a) ? got[a.provider] : undefined
    const b = mine ?? cur[a.provider]
    if (b) next[a.provider] = b
  }
  await chrome.storage.local.set({ balances: next })
  await checkAlerts(next)
  return next
}

/**
 * Accounts were saved: a provider whose account is another one now (login, password or API tokens changed, removed,
 * replaced by a backup) loses its saved figures and its fetch under way. They were the earlier account's, and a
 * refresh within the next seconds would have shown them again.
 */
export async function accountsChanged(before: Partial<Record<Provider, Account>>, after: Partial<Record<Provider, Account>>) {
  const changed = ([...new Set([...Object.keys(before), ...Object.keys(after)])] as Provider[])
    .filter((p) => apiIdentity(before[p]) !== apiIdentity(after[p]))
  if (!changed.length) return
  for (const p of changed) inflight.delete(p)
  const cur = await loadBalances()
  if (!changed.some((p) => cur[p])) return
  const next = { ...cur }
  for (const p of changed) delete next[p]
  await chrome.storage.local.set({ balances: next })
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
  const id = apiIdentity(a)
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
        await updateProxies(a.provider, id, (list) => applyOrderExpiry(list, orders))
      })
    }
  } else if (a.provider === 'GEONODE') {
    const auth = geonodeAuth(a)
    if (auth) {
      await part(async () => {
        const basic = btoa(String.fromCharCode(...new TextEncoder().encode(`${auth[0]}:${auth[1]}`)))
        const t = parseGeonodeTraffic(await apiText(apiFetch, a.provider, GEONODE_USAGE_URL, { Authorization: `Basic ${basic}` }))
        b.trafficLeftBytes = t.left
        b.trafficTotalBytes = t.total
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
      // Regular refresh: only the expiry of proxies already imported ("Refresh from provider" imports new ones).
      await updateProxies(a.provider, id, (cur) => {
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

/**
 * Rewrites an account's proxy list in the worker (never from a page's stale copy); [fn] returns null for no change.
 * Only while the account is still the one ([id], its [apiIdentity]) the answer was fetched with: checked inside the
 * save, so an answer for an earlier account never lands in its successor's list.
 */
async function updateProxies(provider: Provider, id: string, fn: (list: Account['proxies']) => Account['proxies'] | null) {
  const cur = (await loadSecrets()).accounts[provider]
  if (!cur || apiIdentity(cur) !== id || !fn(cur.proxies)) return
  await updateSecrets((x) => {
    const a = x.accounts[provider]
    const list = a && apiIdentity(a) === id ? fn(a.proxies) : null
    return a && list ? { ...x, accounts: { ...x.accounts, [provider]: { ...a, proxies: list } } } : x
  })
}

/** mobileproxy.space "Refresh from provider": imports the account's proxies (updates / replaces imported ones, keeps hand-added). */
export async function importProxies(apiFetch: ApiFetch, provider: Provider): Promise<number> {
  const a = (await loadSecrets()).accounts[provider]
  if (provider !== 'MOBILEPROXY') throw new Error(`${PROVIDER_LABEL[provider]} can't list proxies`)
  if (!a?.apiToken.trim()) throw new Error('Enter your mobileproxy.space API token first')
  const id = apiIdentity(a)
  const list = parseMobileproxyList(await apiText(apiFetch, provider, mobileproxyUrl('get_my_proxy'), { Authorization: `Bearer ${a.apiToken.trim()}` }))
  let stale = false
  await updateSecrets((x) => {
    const cur = x.accounts[provider]
    // The account was changed while the list was on its way: it is the earlier account's.
    stale = !cur || apiIdentity(cur) !== id
    return cur && !stale ? { ...x, accounts: { ...x.accounts, [provider]: { ...cur, proxies: mergeRemote(cur.proxies, list) } } } : x
  })
  if (stale) throw new Error('The account was changed meanwhile. Refresh again.')
  log.info(`imported ${list.length} proxies from ${PROVIDER_LABEL[provider]}`)
  return list.length
}
