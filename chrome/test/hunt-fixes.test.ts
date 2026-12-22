// Fixes from the second December 2026 bug hunt (gate, rebuilds, helper, worker restarts), against a fake `chrome` and a
// fake helper process as in tunnel.test.ts.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { type AppSettings, normalizeChains, defaultSettings, emptyAccount, emptyApiKeys, hop, normSettings, reconcile } from '../src/core/models'

let settings: AppSettings
let noAccounts = false
let unreadable = false
let vpnProfiles: { id: string; name: string; config: string }[] = []
let useHelper = false
const secrets = () => ({
  accounts: noAccounts ? {} : { IPROYAL: { ...emptyAccount('IPROYAL'), username: 'u', password: 'p' } },
  apiKeys: emptyApiKeys(), vpnProfiles, mullvad: mull,
})
const tick = () => new Promise((r) => setTimeout(r, 1))

vi.mock('../src/background/store', () => {
  class SecretsUnreadableError extends Error {}
  return {
    SecretsUnreadableError,
    loadSettings: async () => { await tick(); return normSettings(JSON.parse(JSON.stringify(settings))) },
    updateSettings: async (fn: (s: AppSettings) => AppSettings) => { await tick(); settings = reconcile(settings, fn(settings)); await tick(); return settings },
    loadSecrets: async () => { await tick(); if (unreadable) throw new SecretsUnreadableError("Saved accounts can't be read right now (x)"); return secrets() },
    updateSecrets: async () => secrets(),
    loadPrefs: async () => { await tick(); return { useHelper, webRtcProtection: true } },
    addUsage: async () => undefined,
  }
})

let ops: string[]
let session: Record<string, unknown>
let local: Record<string, unknown>
let gateClosed: boolean
let pac: string | null
let hold: Record<string, Promise<void> | undefined>
const defer = () => { let release!: () => void; const p = new Promise<void>((r) => { release = r }); return { p, release } }

function fakeChrome() {
  const call = async (name: string, effect?: () => void) => { ops.push(name); effect?.(); await tick(); if (hold[name]) await hold[name] }
  return {
    runtime: { id: 'ext', getURL: (p: string) => `chrome-extension://ext/${p}`, connectNative: () => native() },
    tabs: { TAB_ID_NONE: -1 },
    storage: {
      session: {
        get: async (k: string | string[]) => { await tick(); return Object.fromEntries([k].flat().filter((x) => x in session).map((x) => [x, JSON.parse(JSON.stringify(session[x]))])) },
        set: async (o: Record<string, unknown>) => { Object.assign(session, JSON.parse(JSON.stringify(o))) },
      },
      local: {
        get: async (k: string) => (k in local ? { [k]: local[k] } : {}),
        set: async (o: Record<string, unknown>) => { Object.assign(local, o) },
      },
    },
    extension: { isAllowedIncognitoAccess: () => call('incognito?').then(() => false) },
    proxy: { settings: {
      set: (o: any) => call('proxy.set', () => { pac = o.value.pacScript.data }),
      clear: () => call('proxy.clear', () => { pac = null; onClear() }),
      get: () => call('proxy.get').then(() => ({ levelOfControl: level() })),
    } },
    declarativeNetRequest: {
      ResourceType: { MAIN_FRAME: 'main_frame', XHR: 'xmlhttprequest' },
      updateSessionRules: (o: any) => call(o.addRules ? 'gate.close' : 'gate.open', () => { gateClosed = !!o.addRules }),
    },
    privacy: { network: { webRTCIPHandlingPolicy: { set: () => call('webrtc.set'), clear: () => call('webrtc.clear') } } },
    action: { setBadgeText: async () => undefined, setBadgeBackgroundColor: async () => undefined },
    notifications: { create: () => undefined },
    browsingData: { remove: () => call('authcache.clear') },
  }
}

/** Network as seen through the proxy: probe 204, IP echo = `exitIp`, reputation sources clean. `netHold` holds a URL back. */
let exitIp: string
let netHold: Record<string, Promise<void>>
let fetched: string[]
async function fakeFetch(url: string): Promise<Response> {
  fetched.push(url)
  await tick()
  for (const [k, p] of Object.entries(netHold)) if (url.includes(k)) await p
  if (url.includes('generate_204')) return new Response(null, { status: 204 })
  if (url.includes('ipify')) return new Response(JSON.stringify({ ip: exitIp }))
  if (url.includes('ipapi.is')) return new Response(JSON.stringify({ is_proxy: false, is_datacenter: false }))
  if (url.includes('proxycheck')) return new Response(JSON.stringify({ status: 'ok', [exitIp]: { proxy: 'no', type: 'Residential' } }))
  if (url.includes('ip-api.com')) return new Response(JSON.stringify({ status: 'success', proxy: false, hosting: false }))
  if (url.includes('dns-query')) return new Response(JSON.stringify({ Status: 3 }))
  return new Response('', { status: 500 })
}

let started: any[] = []
const until = async (pred: () => boolean, what: string, ms = 3000) => {
  const end = Date.now() + ms
  while (!pred()) { if (Date.now() > end) throw new Error(`timeout: ${what}; ops=${ops.join(',')}`); await tick() }
}
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms))
const BLACKHOLE = 'PROXY 127.0.0.1:9'

let level: () => string = () => 'controllable_by_this_extension'
let onClear: () => void = () => {}
let mull: any = null
let tunnels: any[] = []
let native: () => any = () => { throw new Error('no helper') }
/** Fake helper process: answers per command; a handler returning undefined never answers. */
let spawned = 0
let hcalls: string[] = []
function helperPort(h: Record<string, (m: any) => any>) {
  const base: Record<string, (m: any) => any> = {
    hello: () => ({ version: 'x', platform: 'y' }), start: () => ({ port: 5000 + spawned * 100 + hcalls.length }), stop: () => ({}), upstream: () => ({}),
    closeConns: () => ({}), probe: () => ({ ms: 5 }), status: () => ({ down: 0, up: 0, conns: 0, connFails: 0, failedHosts: 0, answered: 0, unanswered: 0 }),
    vpnPing: () => ({ ms: 1 }),
  }
  native = () => {
    spawned++
    const ml: any[] = []; let dead = false
    return {
      onMessage: { addListener: (f: any) => ml.push(f) }, onDisconnect: { addListener: () => {} }, disconnect: () => { dead = true },
      postMessage: (m: any) => { hcalls.push(m.cmd); if (m.cmd === 'start') started.push(m); void (async () => {
        await tick(); const f = h[m.cmd] ?? base[m.cmd]
        if (!f) { ml.forEach((l) => l({ id: m.id, ok: false, error: 'net', code: 'net' })); return }
        const r = await f(m); if (r === undefined || dead) return
        ml.forEach((l) => l({ id: m.id, ok: true, ...r })) })() },
    }
  }
  useHelper = true
}
/** Ends a tunnel's timers and writes without a disconnect, as a killed worker would. */
const stop = (t: any) => { t.stopHealth(); t.persist = () => {}; t.checkToken++; t.rt.status = { ...t.rt.status, phase: 'DISCONNECTED' } }
/** The worker dies and a new one starts with what chrome.storage.session has. */
const newWorker = async (t: any) => { const saved = JSON.parse(JSON.stringify(session)); stop(t); session = saved; vi.resetModules(); return make() }
/** One health tick with every pacing timer expired. */
const tickNow = async (t: any) => { t.lastProbe = 0; t.lastCheckKick = 0; await t.alarm(); await sleep(30) }
const useChainVpn = (on = true) => { settings = reconcile(settings, { ...settings, chainEnabled: on, vpnExit: on ? 'wg:v1' : settings.vpnExit }) }
const starts = () => hcalls.filter((c) => c === 'start').length
const KEY = 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA='
const wgProfile = [{ id: 'v1', name: 'vpn', config: `[Interface]\nPrivateKey = ${KEY}\nAddress = 10.0.0.2/32\nDNS = 10.64.0.1\n[Peer]\nPublicKey = ${KEY}\nEndpoint = 192.0.2.1:51820\n` }]
const make = async () => {
  const { Tunnel } = await import('../src/background/tunnel')
  const t: any = new Tunnel(); tunnels.push(t)
  return t
}
const up = async () => {
  const t = await make(); await t.connect(true)
  await until(() => t.status.phase === 'CONNECTED' && !t.status.trafficBlocked, 'connected and checked')
  return t
}
beforeEach(() => {
  level = () => 'controllable_by_this_extension'; onClear = () => {}; native = () => { throw new Error('no helper') }; spawned = 0; hcalls = []; started = []; mull = null
  settings = { ...defaultSettings() }
  noAccounts = false; unreadable = false; vpnProfiles = []; useHelper = false
  ops = []; session = {}; local = {}; gateClosed = false; pac = null; hold = {}; netHold = {}; fetched = []; exitIp = '198.51.100.1'
  vi.stubGlobal('chrome', fakeChrome())
  vi.stubGlobal('fetch', fakeFetch)
  vi.resetModules()
})
afterEach(async () => {
  // log.ts writes to chrome.storage.session 300 ms later: write now, before the fake chrome goes away (S12).
  for (const t of tunnels) stop(t)
  tunnels = []
  ;(await import('../src/background/log')).flushLog()
  vi.unstubAllGlobals()
})

describe('another extension takes the proxy settings', () => {
  it('Re-check cannot reopen the gate or say connected', async () => {
    const t = await up()
    level = () => 'controlled_by_other_extensions'
    await t.proxySettingsChanged('x')
    exitIp = '192.0.2.77' // the worker's own requests go direct now: the echo shows the real IP
    t.recheck(); await sleep(150)
    await t.alarm(); await sleep(50)
    expect(gateClosed).toBe(true)
    expect(t.status.phase).toBe('PROXY_DOWN')
    expect(t.status.exitIp).toBeUndefined()
    expect(t.status.message).toMatch(/Another extension.*traffic blocked/)
  })
  it.each(['generate_204', 'ipify', 'ipapi.is'])('a check waiting for %s meanwhile does not open the gate', async (url) => {
    const p = defer(); netHold = { [url]: p.p }
    const t = await make(); await t.connect(true)
    await until(() => fetched.some((u) => u.includes(url)), 'asked')
    level = () => 'controlled_by_other_extensions' // no event: the check itself has to notice
    p.release(); await sleep(150)
    expect(gateClosed).toBe(true)
    expect(t.status.phase).toBe('PROXY_DOWN')
  })
  it('rebuilds and opens again once the settings are back', async () => {
    const t = await up()
    level = () => 'controlled_by_other_extensions'
    await t.proxySettingsChanged('x')
    level = () => 'controlled_by_this_extension'
    await t.proxySettingsChanged('x')
    await until(() => t.status.phase === 'CONNECTED' && !gateClosed, 'back')
  })
})

describe('what runs is what the settings say', () => {
  const place = (country: string) => ({ country, countryName: country, state: '', stateName: '', city: '', cityName: '' }) as any
  const chain = (id: string) => ({ id, name: id, hops: [hop('PROXY', { provider: 'IPROYAL', location: place(id) })], dns: { mode: 'DEFAULT', servers: [] }, badIpAction: 'BLOCK', tailnet: false }) as any
  it('switching between chains that differ only in location switches the proxy, each with its own session', async () => {
    settings = normalizeChains({ ...defaultSettings(), chains: [chain('us'), chain('de')], activeChain: 'us' })
    const t = await up()
    const us = settings.sessionId
    expect(t.rt.endpoint.password).toContain('country-us')
    settings = reconcile(settings, { ...settings, activeChain: 'de' })
    await t.settingsChanged()
    expect(t.rt.endpoint.password).toContain('country-de')
    expect(settings.sessionId).toBeTruthy()
    expect(settings.sessionId).not.toBe(us)
    settings = reconcile(settings, { ...settings, activeChain: 'us' })
    expect(settings.sessionId).toBe(us)
  })
  it('New IP right after the VPN was switched on rebuilds with the VPN instead of swapping the proxy', async () => {
    helperPort({}); vpnProfiles = wgProfile
    const t = await up()
    expect(started.at(-1).wg).toBeNull()
    useChainVpn()
    await t.rotate()
    expect(hcalls).not.toContain('upstream')
    expect(started.at(-1).wg).toContain('[Interface]')
    const n = starts()
    await t.settingsChanged()
    expect(starts()).toBe(n) // already applied: no second rebuild
  })
  it('New IP on the same chain only swaps the proxy login', async () => {
    helperPort({})
    const t = await up()
    await t.rotate(); await t.settingsChanged()
    expect(hcalls.filter((c) => c === 'upstream')).toHaveLength(1)
    expect(starts()).toBe(1)
  })
  it('new credentials the helper refuses: rebuilt, never left on the old ones', async () => {
    let refuse = true
    helperPort({ upstream: () => (refuse ? Promise.resolve({ ok: false, error: 'no upstream' }) : {}) })
    const t = await up()
    await t.rotate()
    expect(t.status.phase).toBe('PROXY_DOWN')
    expect(gateClosed).toBe(true)
    refuse = false
    await tickNow(t)
    await until(() => t.status.phase === 'CONNECTED' && !t.status.trafficBlocked, 'rebuilt')
    expect(starts()).toBe(2)
    expect(started.at(-1).upstream.password).toContain(settings.sessionId)
  })
  it('a VPN that was switched off is not watched for handshakes any more', async () => {
    helperPort({}); vpnProfiles = wgProfile; useChainVpn()
    const t = await up()
    expect(t.status.chainName).toBe('vpn')
    useChainVpn(false)
    await t.settingsChanged(); await until(() => !t.status.trafficBlocked, 'rechecked')
    expect(t.status.chainName).toBeUndefined()
    t.chainStartedAt = Date.now() - 30_000
    await t.alarm(); await sleep(50)
    expect(t.status.repairs).toBe(0)
  })
  it('a routing change during a rebuild is applied afterwards', async () => {
    const s0 = defer()
    helperPort({ start: async () => { await s0.p; return { port: 6001 } } })
    settings = { ...settings, connection: { ...settings.connection, siteSplitMode: 'EXCEPT_SELECTED', sites: ['bank.example'] } }
    const { evalPac } = await import('../src/core/pac')
    const t = await make(); const c = t.connect(true)
    await until(() => hcalls.includes('start'), 'starting')
    settings = { ...settings, connection: { ...settings.connection, siteSplitMode: 'ALL' } }
    const changed = t.settingsChanged()
    s0.release(); await c; await changed
    expect(evalPac(pac!, 'https://bank.example/')).toBe('PROXY 127.0.0.1:6001')
  })
  it('a Mullvad chain without a cached server list gets it through the helper', async () => {
    const relays = { locations: { 'se-got': { country: 'Sweden', city: 'Gothenburg' } }, wireguard: { relays: [{ location: 'se-got', hostname: 'se-got-wg-001', ipv4_addr_in: '192.0.2.2', public_key: KEY, active: true }] } }
    const asked: any[] = []
    helperPort({ fetch: (m) => { asked.push(m); return m.url.includes('api.mullvad.net') ? { status: 200, body: JSON.stringify(relays) } : { status: 500, body: '' } } })
    mull = { number: '1234', expiry: '', device: { id: 'd', name: 'n', privateKey: KEY, publicKey: KEY, ipv4: '10.1.1.1/32', ipv6: '' } }
    settings = reconcile(settings, { ...settings, chainEnabled: true, vpnExit: 'mullvad:se' })
    const t = await make(); await t.connect(true)
    expect(t.status.phase).toBe('CONNECTED')
    expect(t.status.chainName).toContain('se-got-wg-001')
    expect(asked.find((m) => m.url.includes('relays')).max).toBe(900 * 1024)
  })
})

describe('IP checks', () => {
  it('a looser threshold lets the blocked IP through at once', async () => {
    settings = { ...settings, autoRotate: false }
    const f = fakeFetch
    vi.stubGlobal('fetch', (u: string) => u.includes('ipapi.is') ? Promise.resolve(new Response(JSON.stringify({ is_datacenter: true }))) : f(u))
    const t = await make(); await t.connect(true)
    await until(() => /IP is suspicious/.test(t.status.message ?? ''), 'blocked')
    settings = { ...settings, rotateThreshold: 'BAD' }
    await t.settingsChanged()
    await until(() => !gateClosed, 'open')
  })
  it('settings that do not matter start no second check', async () => {
    const t = await up(); const token = t.checkToken
    settings = { ...settings, healthIntervalSec: 77 }
    await t.settingsChanged()
    expect(t.checkToken).toBe(token)
  })
  it('a report without any risk source is not cached', async () => {
    let broken = true
    const f = fakeFetch
    vi.stubGlobal('fetch', (u: string) => broken && /ipapi.is|proxycheck/.test(u) ? Promise.reject(new Error('net')) : f(u))
    const t = await make(); await t.connect(true)
    await until(() => /No IP risk source/.test(t.status.message ?? ''), 'unknown')
    expect(gateClosed).toBe(true)
    broken = false
    await tickNow(t); await until(() => !gateClosed, 'open')
  })
  it('an answer whose body never ends times out', async () => {
    const st = setTimeout, f = fakeFetch
    let stall = true
    vi.stubGlobal('setTimeout', (fn: any, ms: any, ...a: any[]) => st(fn, ms >= 1000 ? ms / 200 : ms, ...a))
    vi.stubGlobal('fetch', (u: string) => stall && /ipify|ifconfig|icanhaz/.test(u) ? Promise.resolve({ ok: true, status: 200, text: () => new Promise(() => {}) } as any) : f(u))
    const t = await make(); await t.connect(true)
    await until(() => /Couldn't check the IP/.test(t.status.message ?? ''), 'gave up')
    expect(t.checkRunning).toBe(false)
    stall = false
    t.lastCheckKick = 0; await t.alarm()
    await until(() => !gateClosed, 'open')
  })
  it('an API answer whose body never ends times out', async () => {
    const st = setTimeout
    vi.stubGlobal('setTimeout', (fn: any, ms: any, ...a: any[]) => st(fn, ms >= 1000 ? 5 : ms, ...a))
    vi.stubGlobal('fetch', () => Promise.resolve({ ok: true, status: 200, text: () => new Promise(() => {}) } as any))
    const t = await make()
    await expect(t.apiFetch('https://api.example/')).rejects.toThrow('timed out')
  })
  it('a repair closes the gate, and a failed IP lookup keeps it closed', async () => {
    const t = await up()
    const f = fakeFetch
    vi.stubGlobal('fetch', (u: string) => /ipify|ifconfig|icanhaz/.test(u) ? Promise.resolve(new Response('', { status: 503 })) : f(u))
    await t.repair('proxy unreachable', true); await sleep(80)
    expect(gateClosed).toBe(true)
    expect(t.status.trafficBlocked).toBe(true)
    vi.stubGlobal('fetch', f)
    await tickNow(t); await until(() => !gateClosed, 'open again')
  })
  it('after an outage the IP is looked up again; the text says "blocked" only when it is', async () => {
    const t = await up(); let dead = true; const f = fakeFetch
    vi.stubGlobal('fetch', (u: string) => dead ? Promise.reject(new Error('down')) : f(u))
    for (let i = 0; i < 2; i++) { t.lastProbe = 0; await t.alarm() }
    expect(t.status.phase).toBe('PROXY_DOWN')
    expect(/traffic blocked/.test(t.status.message)).toBe(gateClosed)
    dead = false; exitIp = '203.0.113.200'
    t.lastProbe = 0; await t.alarm()
    await until(() => t.status.exitIp === '203.0.113.200' && !gateClosed, 'new IP checked')
  })
  it('a check that waits for reputation while a reconnect starts does not open the gate', async () => {
    const rep = defer(); netHold = { 'ipapi.is': rep.p }
    const t = await make(); await t.connect(true)
    await until(() => fetched.some((u) => u.includes('ipapi.is')), 'asked')
    const h = defer(); hold = { 'webrtc.set': h.p }
    const c = t.connect(false); await sleep(30)
    rep.release(); await sleep(60)
    expect(gateClosed).toBe(true)
    h.release(); await c
    await until(() => !gateClosed, 'open after its own check')
  })
})

describe('quiet exit-IP watch', () => {
  const later = (t: any) => { t.rt.ipCheckedAt = Date.now() - 6 * 60_000 }
  it('nothing visible happens while the IP stays the same or the lookup fails', async () => {
    const t = await up(); const token = t.checkToken
    later(t); await t.alarm(); await sleep(40)
    expect(t.checkToken).toBe(token)
    const f = fakeFetch
    vi.stubGlobal('fetch', (u: string) => /ipify|ifconfig|icanhaz/.test(u) ? Promise.reject(new Error('x')) : f(u))
    later(t); await t.alarm(); await sleep(40)
    expect(t.checkToken).toBe(token)
    expect(gateClosed).toBe(false)
  })
  it('one odd answer is ignored, two that agree start a check', async () => {
    const t = await up(); const token = t.checkToken
    const f = fakeFetch; let n = 0
    vi.stubGlobal('fetch', (u: string) => u.includes('ipify') && n++ === 0 ? Promise.resolve(new Response(JSON.stringify({ ip: '203.0.113.1' }))) : f(u))
    later(t); await t.alarm(); await sleep(40)
    expect(t.checkToken).toBe(token)
    vi.stubGlobal('fetch', f)
    exitIp = '203.0.113.9'
    later(t); await t.alarm()
    await until(() => t.status.exitIp === '203.0.113.9' && !gateClosed, 'new IP checked')
  })
  it('keeps its schedule across a worker restart', async () => {
    const t = await up()
    const n = await newWorker(t); await n.resume('wake')
    const before = fetched.filter((u) => u.includes('ipify')).length
    await n.alarm(); await sleep(30)
    expect(fetched.filter((u) => u.includes('ipify')).length).toBe(before) // looked up a moment ago
    later(n); n.persist()
    const m = await newWorker(n); await m.resume('wake')
    exitIp = '203.0.113.9'
    await m.alarm()
    await until(() => m.status.exitIp === '203.0.113.9' && !gateClosed, 'new IP checked')
  })
  it('stays off when IP checks are off or the session is not sticky', async () => {
    settings = { ...settings, connection: { ...settings.connection, sticky: false } }
    const t = await up(); const before = fetched.length
    later(t); await t.alarm(); await sleep(30)
    expect(fetched.slice(before).some((u) => u.includes('ipify'))).toBe(false)
  })
})

describe('helper process', () => {
  it('one that hangs is replaced', async () => {
    let hung = false
    const g = (r: any) => () => (hung && spawned === 1 ? undefined : r)
    helperPort({ start: g({ port: 6001 }), stop: g({}), probe: g({ ms: 1 }), status: g({ down: 0, up: 0, conns: 0, connFails: 0, failedHosts: 0 }), closeConns: g({}), hello: g({ version: 'x', platform: 'y' }) })
    const t = await up()
    hung = true
    const st = setTimeout; vi.stubGlobal('setTimeout', (fn: any, ms: any, ...a: any[]) => st(fn, ms >= 1000 ? 5 : ms, ...a))
    for (let i = 0; i < 40 && (spawned < 2 || gateClosed); i++) { t.lastRepairAt = 0; await tickNow(t) }
    expect(spawned).toBe(2)
    expect(gateClosed).toBe(false)
  })
  it('one that crashes on every start is not restarted in a tight loop', async () => {
    let first = true
    helperPort({}); const good = native
    native = () => {
      const p = good(); const dl: any[] = [], post = p.postMessage
      p.onDisconnect = { addListener: (f: any) => dl.push(f) }
      p.postMessage = (m: any) => { if (m.cmd === 'start' && !first) { void tick().then(() => dl.forEach((f) => f())); return } if (m.cmd === 'start') first = false; post(m) }
      return p
    }
    const t = await up(); const n = spawned
    void t.repair('x', true); await sleep(500)
    expect(spawned - n).toBeLessThan(4)
    expect(t.status.phase).toBe('PROXY_DOWN')
    expect(gateClosed).toBe(true)
  })
  it('repeated exits are restarted at once first, then later and later', async () => {
    helperPort({}); const good = native; const drop: any[] = []
    native = () => { const p = good(); p.onDisconnect = { addListener: (f: any) => drop.push(f) }; return p }
    const t = await up()
    drop.at(-1)(); await until(() => spawned === 2 && !gateClosed, 'restarted at once')
    drop.at(-1)(); await sleep(200)
    expect(spawned).toBe(2)
    expect(t.helperRetry).not.toBeNull()
    await t.disconnect()
    expect(t.helperRetry).toBeNull()
  })
  it('disconnect() fails the calls still waiting', async () => {
    helperPort({ start: () => undefined })
    const { Helper } = await import('../src/background/helper')
    const h = new Helper(); await h.hello()
    const p = h.start({} as any, null, 'x'); const gone = expect(p).rejects.toMatchObject({ code: 'gone' })
    h.disconnect(); await gone
  })
  it('kill switch off: a rebuild while the check probes does not disconnect', async () => {
    settings = { ...settings, killSwitch: false }; vpnProfiles = wgProfile
    let fail: (() => void) | undefined; let stopped = false; let n = 0
    const s2 = defer()
    helperPort({
      probe: () => (n > 1 ? { ms: 1 } : new Promise((r) => { fail = () => r({ ok: false, error: 'use of closed connection' }) })),
      stop: () => { if (n) { stopped = true; fail?.() } return {} },
      start: async () => { n++; if (n > 1) await s2.p; return { port: 6000 + n } },
    })
    const t = await make(); await t.connect(true); await until(() => hcalls.includes('probe'), 'probing')
    useChainVpn()
    const c = t.settingsChanged(); await until(() => stopped, 'stopped'); await sleep(50)
    expect(t.status.phase).toBe('CONNECTING')
    expect(pac).not.toBeNull()
    s2.release(); await c
    await until(() => t.status.phase === 'CONNECTED' && !gateClosed, 'up with the VPN')
  })
})

describe('worker restarts and the extension switched off and on', () => {
  /** The 10 s wait for start events, shortened. */
  const quick = () => { const st = setTimeout; vi.stubGlobal('setTimeout', (fn: any, ms: any, ...a: any[]) => st(fn, ms === 10_000 ? 40 : ms, ...a)) }
  it('a worker that died during a session switch reconnects', async () => {
    const t = await up()
    const h = defer(); hold = { 'authcache.clear': h.p }
    void t.rotate(); await until(() => t.status.phase === 'ROTATING', 'rotating'); await sleep(20)
    hold = {}
    const n = await newWorker(t); await n.resume('wake')
    await until(() => n.status.phase === 'CONNECTED' && !gateClosed, 'back')
    h.release()
  })
  it('a settled direct connection carries on without a reconnect', async () => {
    const t = await up(); const n = await newWorker(t); ops = []
    await n.resume('wake')
    expect(ops).not.toContain('proxy.set')
    expect(n.status.phase).toBe('CONNECTED')
  })
  it('a Restart that failed keeps blocking after a worker restart, kill switch off', async () => {
    settings = { ...settings, killSwitch: false }
    const t = await up(); const f = fakeFetch
    vi.stubGlobal('fetch', () => Promise.reject(new Error('down')))
    await t.restart(); await until(() => t.status.phase === 'PROXY_DOWN', 'down')
    const n = await newWorker(t); await n.resume('wake')
    await tickNow(n); await tickNow(n)
    expect(n.status.phase).toBe('PROXY_DOWN')
    expect(gateClosed).toBe(true); expect(pac).not.toBeNull()
    vi.stubGlobal('fetch', f)
    await tickNow(n); await until(() => !gateClosed, 'open after a check')
    expect(n.rt.restarting).toBe(false)
  })
  it('switched off and on again: no event comes, it reconnects by itself', async () => {
    quick(); settings = { ...settings, wasConnected: true, autoConnect: true }
    const t = await make(); await t.resume('wake')
    expect(t.status.phase).toBe('DISCONNECTED')
    await until(() => t.status.phase === 'CONNECTED' && !gateClosed, 'connected')
    const token = t.checkToken
    await t.resume('startup'); await t.resume('installed') // late events change nothing
    expect(t.checkToken).toBe(token)
  })
  it('auto-connect off: neither the timer nor a late browser start connects, and nothing of ours stays in Chrome', async () => {
    quick(); settings = { ...settings, wasConnected: true, autoConnect: false }; pac = 'stale'
    const t = await make(); await t.resume('wake')
    await until(() => pac === null, 'cleaned up')
    await t.resume('startup')
    expect(t.status.phase).toBe('DISCONNECTED')
    expect(ops).not.toContain('proxy.set')
  })
  it('auto-connect off: a late reload event still brings the connection back', async () => {
    quick(); settings = { ...settings, wasConnected: true, autoConnect: false }
    const t = await make(); await t.resume('wake')
    await until(() => !settings.wasConnected, 'decided')
    await t.resume('installed')
    expect(t.status.phase).toBe('CONNECTED')
  })
  it('auto-connect off: an update reported before the browser start does not leave it connected', async () => {
    settings = { ...settings, wasConnected: true, autoConnect: false }
    const t = await make(); await t.resume('installed'); await t.resume('startup')
    expect(t.status.phase).toBe('DISCONNECTED')
    expect(pac).toBeNull(); expect(settings.wasConnected).toBe(false)
    await t.connect(true); await t.resume('startup') // turned on by the user: stays
    expect(t.status.phase).toBe('CONNECTED')
  })
  it('an event in time decides alone', async () => {
    quick(); settings = { ...settings, wasConnected: true, autoConnect: false }
    const t = await make(); await t.resume('wake'); await t.resume('installed')
    await until(() => !gateClosed && t.status.phase === 'CONNECTED', 'connected')
    await sleep(80)
    expect(t.status.phase).toBe('CONNECTED')
    expect(settings.wasConnected).toBe(true)
  })
})

describe('direct-mode request outcomes', () => {
  it('LAN and excluded sites do not hide failing tabs', async () => {
    settings = { ...settings, connection: { ...settings.connection, siteSplitMode: 'EXCEPT_SELECTED', sites: ['bank.example'] } }
    const t = await up(); const now = Date.now()
    t.directRequests.note(false, 'a.com', now - 25_000); t.directRequests.note(false, 'b.com', now - 20_000); t.directRequests.note(false, 'c.com', now - 10_000)
    t.noteRequest(true, '192.168.1.1'); t.noteRequest(true, 'www.bank.example')
    const down = t.status.sessionDown
    t.noteBytes(1000, 'nas.local'); expect(t.status.sessionDown).toBe(down)
    t.noteBytes(1000, 'a.com'); expect(t.status.sessionDown).toBe(down + 1000)
    await t.alarm(); await sleep(30)
    expect(t.status.repairs).toBe(1)
  })
  it('goesDirect agrees with the PAC', async () => {
    const { buildPac, evalPac, goesDirect } = await import('../src/core/pac')
    const hosts = ['localhost', 'x.localhost', '127.0.0.1', '10.1.2.3', '172.16.0.1', '172.32.0.1', '192.168.1.1', '192.169.1.1', '169.254.1.1', '8.8.8.8',
      'nas', 'nas.local', 'box.lan', 'a.home.arpa', 'fritz.box', 'x.fritz.box', 'bank.example', 'www.bank.example', 'notbank.example', 'example.com', 'check.example', '[::1]', '[fd00::1]', '[fe80::1]', '[2001:db8::1]']
    for (const bypassLan of [true, false]) for (const splitMode of ['ALL', 'EXCEPT_SELECTED', 'ONLY_SELECTED'] as const) for (const sites of [[], ['bank.example', 'check.example', '192.168.1.1']]) {
      const o = { bypassLan, splitMode, sites, checkHosts: ['check.example'] }
      const script = buildPac({ ...o, proxy: 'PROXY p:1' })
      for (const h of hosts) expect(`${h} ${goesDirect(h, o)}`, JSON.stringify(o)).toBe(`${h} ${evalPac(script, `http://${h}/`) === 'DIRECT'}`)
    }
  })
})
