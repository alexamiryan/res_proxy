import { describe, expect, it } from 'vitest'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { buildEndpoint, profileFrom } from '../src/core/presets'
import {
  type Provider, type ProxyType, type StaticProxy, accountReady, defaultSettings, emptyAccount, emptyStaticProxy, ipLocked, normSettings,
  proxyTypeOf, selectedProxy,
} from '../src/core/models'
import {
  IPROYAL_ORDERS_URL, applyOrderExpiry, dueAlerts, expiryHint, mergePasted, mergeRemote, nextAlerts, parseGeonodeTraffic, parseIpRoyalMe, parseIpRoyalOrders,
  parseMobileproxyBalance, parseMobileproxyList, parseProxyList, rotateRequestUrl, soonestOrder,
} from '../src/core/providers'

const VEC = join(__dirname, '../../shared/test-vectors')

describe('providers (shared vectors)', () => {
  const v = JSON.parse(readFileSync(join(VEC, 'providers.json'), 'utf8'))
  // Compares only the fields the vector lists (ids are random; names / expiry only where given).
  const pick = (p: object, like: Record<string, unknown>) => Object.fromEntries(Object.keys(like).map((k) => [k, (p as Record<string, unknown>)[k]]))
  const same = (got: StaticProxy[], want: Record<string, unknown>[]) => {
    expect(got).toHaveLength(want.length)
    got.forEach((p, i) => expect(pick(p, want[i])).toEqual(want[i]))
  }

  for (const c of v.paste as { name: string; provider: Provider; type: ProxyType; text: string; proxies: Record<string, unknown>[] }[]) {
    it(`paste: ${c.name}`, () => same(parseProxyList(c.text, c.provider, c.type), c.proxies))
  }

  it('IPRoyal /me', () => expect(parseIpRoyalMe(JSON.stringify(v.iproyalMe.body))).toEqual({ trafficLeftBytes: v.iproyalMe.trafficLeftBytes }))
  it('IPRoyal orders', () => expect(parseIpRoyalOrders(JSON.stringify(v.iproyalOrders.body))).toEqual(v.iproyalOrders.orders))
  it('IPRoyal orders URL', () => expect(IPROYAL_ORDERS_URL).toBe(v.iproyalOrders.url))
  it('mobileproxy.space proxy list', () => same(parseMobileproxyList(JSON.stringify(v.mobileproxyList.body)), v.mobileproxyList.proxies))
  it('mobileproxy.space balance and errors', () => {
    expect(parseMobileproxyBalance(JSON.stringify(v.mobileproxyBalance.body))).toBe(v.mobileproxyBalance.balance)
    expect(() => parseMobileproxyBalance(JSON.stringify(v.mobileproxyError.body))).toThrow(v.mobileproxyError.error)
    expect(() => parseMobileproxyList(JSON.stringify(v.mobileproxyError.body))).toThrow(v.mobileproxyError.error)
  })
  it('Geonode traffic left', () => expect(parseGeonodeTraffic(JSON.stringify(v.geonodeUsage.body))).toEqual({ left: v.geonodeUsage.leftBytes, total: v.geonodeUsage.totalBytes }))
  it('Geonode: overused = 0, no total = an error', () => {
    const body = (d: object) => JSON.stringify({ data: { bandwidth: { data: d } } })
    expect(parseGeonodeTraffic(body({ default: 2e9, totalBandwidthInGB: 1 }))).toEqual({ left: 0, total: 1e9 })
    expect(() => parseGeonodeTraffic(body({ default: 2e9 }))).toThrow()
  })

  it('applies IPRoyal order expiry by host', () => {
    const orders = parseIpRoyalOrders(JSON.stringify(v.iproyalOrders.body))
    const list = parseProxyList(v.paste[0].text, 'IPROYAL', 'ISP')
    const other = { ...emptyStaticProxy('ISP'), host: '9.9.9.9' }
    const got = applyOrderExpiry([...list, other], orders)!
    expect(got.map((p) => p.expiresAt)).toEqual([1776680712000, 1776680712000, 0])
    expect(applyOrderExpiry(got, orders)).toBeNull()
    expect(soonestOrder(orders, 'MOBILE')).toBe(1772323200000)
  })

  it('merges a refresh: remote entries updated in place, gone ones dropped, hand-added kept', () => {
    const fetched = parseMobileproxyList(JSON.stringify(v.mobileproxyList.body))
    const mine = { ...emptyStaticProxy('MOBILE'), host: 'mine.example' }
    const old123 = { ...fetched[0], id: 'keepme', password: 'old' }
    const gone = { ...emptyStaticProxy('MOBILE'), host: 'gone', remoteId: '999' }
    const got = mergeRemote([mine, old123, gone], fetched)
    expect(got.map((p) => p.host)).toEqual(['mine.example', 's1.example.com', '5.6.7.8'])
    expect(got[1]).toMatchObject({ id: 'keepme', password: 'xyz789' })
  })

  it('merges pasted lines into an existing list without changing ids', () => {
    const [a] = parseProxyList('1.1.1.1:8000:u:p', 'GEONODE', 'ISP')
    const got = mergePasted([{ ...a, id: 'x1', name: 'Home' }], parseProxyList('1.1.1.1:8000:u:new\n2.2.2.2:8000:u:p', 'GEONODE', 'ISP'))
    expect(got).toHaveLength(2)
    expect(got[0]).toMatchObject({ id: 'x1', name: 'Home', password: 'new' })
  })

  it('adds format=json to mobileproxy.space change-IP links only', () => {
    expect(rotateRequestUrl('https://changeip.mobileproxy.space/?proxy_key=k123')).toBe('https://changeip.mobileproxy.space/?proxy_key=k123&format=json')
    expect(rotateRequestUrl('https://changeip.mobileproxy.space/?proxy_key=k&format=json')).toBe('https://changeip.mobileproxy.space/?proxy_key=k&format=json')
    expect(rotateRequestUrl('https://apid.iproyal.com/v1/x')).toBe('https://apid.iproyal.com/v1/x')
  })
})

describe('balance alerts', () => {
  const now = Date.UTC(2026, 0, 10)
  const DAY = 86_400_000
  const acc = (provider: Provider, proxies: StaticProxy[] = []) => ({ ...emptyAccount(provider), proxies })

  it('alerts on low traffic and on the soonest expiring proxy per type, once per crossing', () => {
    const s = defaultSettings()
    const isp = [{ ...emptyStaticProxy('ISP'), name: 'a', expiresAt: now + 2 * DAY }, { ...emptyStaticProxy('ISP'), name: 'b', expiresAt: now + DAY }]
    const accounts = { IPROYAL: acc('IPROYAL', isp) }
    const balances = { IPROYAL: { provider: 'IPROYAL' as const, trafficLeftBytes: 500 * 1024 * 1024, fetchedAt: now } }
    const due = dueAlerts(s, accounts, balances, now)
    expect(due.map((a) => a.key)).toEqual(['traffic:IPROYAL', 'expiry:IPROYAL:ISP'])
    expect(due[1].text).toContain('b expires tomorrow')
    let n = nextAlerts(due, [])
    expect(n.show).toHaveLength(2)
    n = nextAlerts(due, n.notified)
    expect(n.show).toHaveLength(0)
    // Traffic recovers (re-armed), then drops again: alerts again.
    const topped = { IPROYAL: { ...balances.IPROYAL, trafficLeftBytes: 50e9 } }
    n = nextAlerts(dueAlerts(s, accounts, topped, now), n.notified)
    expect(n.notified).toEqual(['expiry:IPROYAL:ISP'])
    expect(nextAlerts(due, n.notified).show.map((a) => a.key)).toEqual(['traffic:IPROYAL'])
  })

  it('uses plan expiry only when no proxy of the type has one; respects the switch and thresholds', () => {
    const accounts = { IPROYAL: acc('IPROYAL', [emptyStaticProxy('MOBILE')]) }
    const balances = { IPROYAL: { provider: 'IPROYAL' as const, mobileExpiry: now - DAY, trafficLeftBytes: 2e9, fetchedAt: now } }
    expect(dueAlerts(defaultSettings(), accounts, balances, now).map((a) => a.text)).toEqual(['Mobile plan has expired. Renew it with IPRoyal.'])
    expect(dueAlerts({ ...defaultSettings(), balanceAlerts: false }, accounts, balances, now)).toEqual([])
    expect(dueAlerts({ ...defaultSettings(), lowTrafficMb: 4096 }, accounts, balances, now).map((a) => a.key)).toContain('traffic:IPROYAL')
    // Geonode reports traffic left too: same alert.
    expect(dueAlerts(defaultSettings(), { GEONODE: acc('GEONODE') }, { GEONODE: { provider: 'GEONODE', trafficLeftBytes: 1, fetchedAt: now } }, now).map((a) => a.key)).toEqual(['traffic:GEONODE'])
  })

  it('warns below 5% of the traffic bought, one alert at a time (the lowest limit crossed)', () => {
    const keys = (left: number, total?: number) => dueAlerts(defaultSettings(), { GEONODE: acc('GEONODE') },
      { GEONODE: { provider: 'GEONODE', trafficLeftBytes: left, trafficTotalBytes: total, fetchedAt: now } }, now).map((a) => a.key)
    expect(keys(3e9, 60e9)).toEqual([])
    expect(keys(2.999e9, 60e9)).toEqual(['traffic5:GEONODE'])
    expect(keys(0.52e9, 60e9)).toEqual(['traffic:GEONODE'])
    // A small plan: the MB limit comes first, then 5%.
    expect(keys(0.9e9, 10e9)).toEqual(['traffic:GEONODE'])
    expect(keys(0.4e9, 10e9)).toEqual(['traffic5:GEONODE'])
    expect(keys(2.999e9)).toEqual([])
  })
})

describe('expiry', () => {
  const acc = emptyAccount
  it('asks for the Main API token only when that is why the expiry is unknown', () => {
    expect(expiryHint(acc('IPROYAL'), 0)).toMatch(/Main API token/)
    expect(expiryHint(acc('IPROYAL'), 5)).toBe('')
    expect(expiryHint({ ...acc('IPROYAL'), apiToken2: 't' }, 0)).toBe('')
    expect(expiryHint(acc('GEONODE'), 0)).toBe('')
  })
})

describe('proxy types', () => {
  it('normalizes the new settings fields with defaults', () => {
    expect(normSettings({ schema: 3 })).toMatchObject({ proxyType: 'RESIDENTIAL', proxyId: '', keepIp: ['ISP'], balanceAlerts: true, lowTrafficMb: 1024, lowDays: 5 })
    expect(normSettings({ schema: 3, keepIp: [] }).keepIp).toEqual([])
    expect(normSettings({ schema: 3, keepIp: ['MOBILE', 'BOGUS', 'MOBILE'], proxyType: 'NOPE' })).toMatchObject({ keepIp: ['MOBILE'], proxyType: 'RESIDENTIAL' })
    expect(normSettings({ provider: 'MOBILEPROXY' }).provider).toBe('MOBILEPROXY')
  })

  it('selects the static proxy, falls back to the first, and locks by type', () => {
    const a = {
      ...emptyAccount('IPROYAL'),
      proxies: [{ ...emptyStaticProxy('ISP'), id: 'i1', host: 'h1' }, { ...emptyStaticProxy('ISP'), id: 'i2', host: 'h2', httpPort: 1, username: ' u ' }],
    }
    const s = { ...defaultSettings(), proxyType: 'ISP' as const, proxyId: 'i2' }
    expect(selectedProxy(s, a)?.id).toBe('i2')
    expect(selectedProxy({ ...s, proxyId: 'gone' }, a)?.id).toBe('i1')
    expect(ipLocked(s)).toBe(true)
    expect(ipLocked({ ...s, keepIp: [] })).toBe(false)
    expect(accountReady(a, 'ISP')).toBe(true)
    expect(accountReady(a, 'RESIDENTIAL')).toBe(false)
    // A provider without the type uses its default type.
    expect(proxyTypeOf({ ...s, provider: 'MOBILEPROXY' })).toBe('MOBILE')
    const p = profileFrom(a, s)
    expect(p).toMatchObject({ proxyType: 'ISP', sticky: false, sessionId: '' })
    expect(buildEndpoint(p)).toEqual({ host: 'h2', port: 1, protocol: 'HTTP', username: 'u', password: '' })
  })
})

describe('backups keep ISP / mobile lists and the new settings', () => {
  it('round-trips through seal / open', async () => {
    const { seal, open, normPayload } = await import('../src/core/backup')
    const acc = {
      ...emptyAccount('IPROYAL'), username: 'u', password: 'p', apiToken: 't1', apiToken2: 't2',
      proxies: [
        { ...emptyStaticProxy('ISP'), id: 'i1', name: 'Pixel 8', host: '1.2.3.4', httpPort: 12323, socksPort: 12324, username: 'a', password: 'b', expiresAt: 5 },
        { ...emptyStaticProxy('MOBILE'), id: 'm1', host: 'm.example', httpPort: 7001, rotateUrl: 'https://x/rot', remoteId: '9' },
      ],
    }
    const settings = { ...defaultSettings(), proxyType: 'ISP' as const, proxyId: 'i1', keepIp: ['ISP', 'MOBILE'] as ProxyType[], balanceAlerts: false, lowTrafficMb: 300, lowDays: 7 }
    const payload = normPayload({ version: 1, createdAt: 1, settings, accounts: [acc, { ...emptyAccount('MOBILEPROXY'), apiToken: 'mps' }] })
    const back = await open(await seal(payload, 'pw'), 'pw')
    expect(back).toEqual(payload)
    expect(back.accounts[0].proxies.map((p) => p.name)).toEqual(['Pixel 8', ''])
    expect(back.settings.keepIp).toEqual(['ISP', 'MOBILE'])
    expect(back.settings.lowDays).toBe(7)
  })
})
