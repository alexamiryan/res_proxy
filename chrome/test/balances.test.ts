// background/balances.ts with a fake `chrome` and an in-memory secret store (reliability review R9): figures and
// proxy lists fetched for one account never land on the account that replaced it.
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { type Account, emptyAccount, emptyApiKeys } from '../src/core/models'

type Secrets = { accounts: Partial<Record<string, Account>>; apiKeys: unknown; vpnProfiles: unknown[]; mullvad: null }
let secrets: Secrets
let local: Record<string, any>

vi.mock('../src/background/store', () => ({
  loadSecrets: async () => JSON.parse(JSON.stringify(secrets)),
  updateSecrets: async (fn: (s: Secrets) => Secrets) => { secrets = fn(JSON.parse(JSON.stringify(secrets))); return secrets },
  loadSettings: async () => (await import('../src/core/models')).defaultSettings(),
}))
vi.mock('../src/background/browser', () => ({ notify: () => undefined }))

const defer = () => { let release!: () => void; const p = new Promise<void>((r) => { release = r }); return { p, release } }
const account = (token: string): Account => ({ ...emptyAccount('MOBILEPROXY'), apiToken: token })
const proxy = (remoteId: string) => ({ proxy_id: remoteId, proxy_hostname: `${remoteId}.example`, proxy_http_port: 8080, proxy_login: 'u', proxy_pass: 'p' })

/** The provider's API: money and proxies depend on the token; `hold[token]` keeps that token's answers back. */
let hold: Partial<Record<string, Promise<void>>>
let calls: string[]
const data: Record<string, { money: number; proxies: string[] }> = { A: { money: 100, proxies: ['a1'] }, B: { money: 7, proxies: ['b1'] } }
async function apiFetch(url: string, init?: RequestInit): Promise<Response> {
  const token = String((init?.headers as Record<string, string>).Authorization).replace('Bearer ', '')
  calls.push(`${token}:${url.includes('get_balance') ? 'balance' : 'proxies'}`)
  if (hold[token]) await hold[token]
  return new Response(JSON.stringify(url.includes('get_balance') ? { status: 'ok', balance: data[token].money } : data[token].proxies.map(proxy)))
}

let balances: typeof import('../src/background/balances')

beforeEach(async () => {
  secrets = { accounts: { MOBILEPROXY: account('A') }, apiKeys: emptyApiKeys(), vpnProfiles: [], mullvad: null }
  local = {}
  hold = {}
  calls = []
  ;(globalThis as any).chrome = {
    storage: { local: {
      get: async (k: string) => (k in local ? { [k]: JSON.parse(JSON.stringify(local[k])) } : {}),
      set: async (o: Record<string, unknown>) => { Object.assign(local, JSON.parse(JSON.stringify(o))) },
    } },
  }
  vi.resetModules()
  balances = await import('../src/background/balances')
})

/** What main.ts does on every account save. */
async function switchAccount(to: Account) {
  const before = JSON.parse(JSON.stringify(secrets.accounts))
  secrets = { ...secrets, accounts: { MOBILEPROXY: to } }
  await balances.accountsChanged(before, secrets.accounts as any)
}

describe('balances belong to the account they were fetched with', () => {
  it("an earlier account's refresh that finishes last doesn't replace the new account's figures", async () => {
    const a = defer()
    hold.A = a.p
    const first = balances.refreshBalances(apiFetch, true)
    await vi.waitFor(() => expect(calls).toContain('A:balance'))
    await switchAccount(account('B'))
    const second = await balances.refreshBalances(apiFetch, true)
    expect(second.MOBILEPROXY?.money).toBe(7)
    a.release()
    const late = await first
    expect(late.MOBILEPROXY?.money).toBe(7)
    expect(local.balances.MOBILEPROXY.money).toBe(7)
  })

  it('a changed token within the ten-second gap does not show the previous figures', async () => {
    expect((await balances.refreshBalances(apiFetch, true)).MOBILEPROXY?.money).toBe(100)
    await switchAccount(account('B'))
    expect(local.balances.MOBILEPROXY).toBeUndefined()
    expect((await balances.refreshBalances(apiFetch, true)).MOBILEPROXY?.money).toBe(7)
  })

  it('same-account refreshes still share one fetch, and saving the same account keeps the figures', async () => {
    const a = defer()
    hold.A = a.p
    const one = balances.refreshBalances(apiFetch, true)
    const two = balances.refreshBalances(apiFetch, true)
    await vi.waitFor(() => expect(calls).toContain('A:balance'))
    a.release()
    expect((await one).MOBILEPROXY?.money).toBe(100)
    expect((await two).MOBILEPROXY?.money).toBe(100)
    expect(calls.filter((c) => c === 'A:balance')).toHaveLength(1)
    await switchAccount({ ...account('A'), proxies: [] }) // saved again, nothing the API depends on changed
    expect(local.balances.MOBILEPROXY.money).toBe(100)
  })

  it("a proxy list fetched for the earlier account isn't merged into the new one", async () => {
    const a = defer()
    hold.A = a.p
    const imp = balances.importProxies(apiFetch, 'MOBILEPROXY')
    await vi.waitFor(() => expect(calls).toContain('A:proxies'))
    await switchAccount(account('B'))
    a.release()
    await expect(imp).rejects.toThrow(/changed/)
    expect(secrets.accounts.MOBILEPROXY?.proxies).toEqual([])
    expect(await balances.importProxies(apiFetch, 'MOBILEPROXY')).toBe(1)
    expect(secrets.accounts.MOBILEPROXY?.proxies.map((p) => p.remoteId)).toEqual(['b1'])
  })
})
