// background/tunnel.ts with a fake `chrome` and an in-memory store. Every fake chrome call takes one macrotask;
// `ops` is the order Chrome receives them. Guards the gate / kill-switch / resume fixes from the December 2026 audit
// (A4, A7, F2, F3, F6).
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { type AppSettings, defaultSettings, emptyAccount, emptyApiKeys, hop, normSettings, reconcile } from '../src/core/models'

let settings: AppSettings
let noAccounts = false
let unreadable = false
let vpnProfiles: { id: string; name: string; config: string }[] = []
let useHelper = false
const secrets = () => ({
  accounts: noAccounts ? {} : { IPROYAL: { ...emptyAccount('IPROYAL'), username: 'u', password: 'p' } },
  apiKeys: emptyApiKeys(), vpnProfiles, mullvad: null,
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
    runtime: { id: 'ext', getURL: (p: string) => `chrome-extension://ext/${p}`, connectNative: () => { throw new Error('no helper') } },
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
      clear: () => call('proxy.clear', () => { pac = null }),
      get: () => call('proxy.get').then(() => ({ levelOfControl: 'controllable_by_this_extension' })),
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

const until = async (pred: () => boolean, what: string, ms = 3000) => {
  const end = Date.now() + ms
  while (!pred()) { if (Date.now() > end) throw new Error(`timeout: ${what}; ops=${ops.join(',')}`); await tick() }
}
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms))
const BLACKHOLE = 'PROXY 127.0.0.1:9'

beforeEach(() => {
  settings = { ...defaultSettings() }
  noAccounts = false; unreadable = false; vpnProfiles = []; useHelper = false
  ops = []; session = {}; local = {}; gateClosed = false; pac = null; hold = {}; netHold = {}; fetched = []; exitIp = '198.51.100.1'
  vi.stubGlobal('chrome', fakeChrome())
  vi.stubGlobal('fetch', fakeFetch)
  vi.resetModules()
})
afterEach(async () => {
  // log.ts writes to chrome.storage.session 300 ms later: write now, before the fake chrome goes away (S12).
  ;(await import('../src/background/log')).flushLog()
  vi.unstubAllGlobals()
})

describe('resume after a restart', () => {
  it('extension reload / update while connected reconnects (gate closed, dead PAC first) instead of clearing the proxy', async () => {
    // After chrome.runtime.reload() or an update: chrome.storage.session is empty, settings say the user is connected.
    settings = { ...settings, wasConnected: true, autoConnect: false, killSwitch: true }
    pac = 'function FindProxyForURL(){return "PROXY gw:1"}'
    const { Tunnel } = await import('../src/background/tunnel')
    const t = new Tunnel()
    await t.resume('wake') // main.ts top level: empty session, waits for onInstalled
    expect(ops).toEqual([])
    netHold = { generate_204: defer().p }
    await t.resume('installed')
    await until(() => fetched.some((u) => u.includes('generate_204')), 'connect reached the probe')
    expect(ops).not.toContain('proxy.clear')
    expect(ops[0]).toBe('gate.close')
    expect(pac).toContain('PROXY geo.iproyal.com:12321')
    expect(gateClosed).toBe(true)
    expect(t.status.phase).toBe('CONNECTED')
    expect(t.status.trafficBlocked).toBe(true)
  })

  it('browser start with auto-connect: the gate connect() closed stays closed until the IP is checked', async () => {
    settings = { ...settings, wasConnected: true, autoConnect: true }
    netHold = { generate_204: defer().p } // freeze at the first probe: upstream is up, IP not checked yet
    const { Tunnel } = await import('../src/background/tunnel')
    const t = new Tunnel()
    void t.resume('wake') // main.ts at script evaluation
    void t.resume('startup') // onStartup, dispatched right after
    await until(() => fetched.some((u) => u.includes('generate_204')), 'first probe')
    await sleep(30)
    expect(ops).not.toContain('proxy.clear')
    expect(ops.lastIndexOf('gate.open')).toBeLessThan(ops.indexOf('gate.close'))
    expect(pac).toContain('PROXY geo.iproyal.com:12321')
    expect(gateClosed).toBe(true)
    expect(t.status.trafficBlocked).toBe(true)
  })

  it('browser start without auto-connect turns ResProxy off and clears the proxy', async () => {
    settings = { ...settings, wasConnected: true, autoConnect: false }
    pac = 'old'
    const { Tunnel } = await import('../src/background/tunnel')
    const t = new Tunnel()
    await t.resume('startup')
    expect(pac).toBeNull()
    expect(settings.wasConnected).toBe(false)
  })
})

describe('gate', () => {
  it('a check already running when New IP is clicked does not open the gate for the new, unchecked session', async () => {
    const { Tunnel } = await import('../src/background/tunnel')
    const t = new Tunnel()
    const rep = defer()
    netHold = { 'ipapi.is': rep.p } // the first check waits for a slow reputation source
    await t.connect(true)
    await until(() => fetched.some((u) => u.includes('ipapi.is')), 'first check reaches the reputation sources')
    expect(gateClosed).toBe(true)
    const session1 = t.status.sessionId

    // New IP while "Checking the IP…": freeze the switch at Chrome's auth-cache clearing.
    const cache = defer()
    hold = { 'authcache.clear': cache.p }
    const before = ops.length
    const rotating = t.rotate()
    await until(() => ops.slice(before).includes('authcache.clear'), 'switchSession under way')
    expect(t.status.phase).toBe('ROTATING')

    rep.release() // the old check finishes: CLEAN for the old IP
    await sleep(40)
    expect(gateClosed).toBe(true)
    expect(t.status.trafficBlocked).toBe(true)

    // The switch completes with a new session = a new exit IP; hold its probe.
    exitIp = '203.0.113.99'
    const probe = defer()
    netHold = { generate_204: probe.p }
    cache.release()
    await rotating
    expect(t.status.sessionId).not.toBe(session1)
    await sleep(20)
    expect(gateClosed).toBe(true)
    expect(t.status.trafficBlocked).toBe(true)

    // Only the new session's own check opens it.
    probe.release()
    await until(() => !gateClosed && !t.status.trafficBlocked, 'new check opened the gate')
    expect(t.status.report?.ip).toBe('203.0.113.99')
  })
})

describe('kill switch on reconnect paths', () => {
  it('accounts that can\'t be decrypted on a reconnect: PROXY_DOWN with the dead PAC and the gate closed, retrying', async () => {
    const { Tunnel } = await import('../src/background/tunnel')
    const t = new Tunnel()
    await t.connect(true)
    await until(() => t.status.phase === 'CONNECTED' && !t.status.trafficBlocked, 'connected and checked')
    unreadable = true
    await t.connect() // what guard() / repair() / resume() call
    expect(t.status.phase).toBe('PROXY_DOWN')
    expect(t.status.message).toMatch(/can't be read.*retrying/)
    expect(pac).toContain(BLACKHOLE)
    expect(gateClosed).toBe(true)
    expect(settings.wasConnected).toBe(true)
  })

  it('a missing account when the user connects turns ResProxy back off with the reason', async () => {
    noAccounts = true
    const { Tunnel } = await import('../src/background/tunnel')
    const t = new Tunnel()
    await t.connect(true)
    expect(t.status.phase).toBe('ERROR')
    expect(t.status.message).toMatch(/Add your IPRoyal account/)
    expect(settings.wasConnected).toBe(false)
  })

  it('worker restart in helper mode with a VPN chain and no helper: blocked and retrying, never direct', async () => {
    const key = 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA='
    vpnProfiles = [{ id: 'v1', name: 'vpn', config: `[Interface]\nPrivateKey = ${key}\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = ${key}\nEndpoint = 192.0.2.1:51820\n` }]
    useHelper = true // chrome.runtime.connectNative throws in this fake: the helper can't be started
    settings = reconcile(settings, { ...settings, chainEnabled: true, vpnExit: 'wg:v1', wasConnected: true, killSwitch: true })
    expect(settings.chainEnabled).toBe(true)
    // State a restarted worker finds: connected through the helper, PAC pointing at the (dead) helper port.
    session = { runtime: { status: { phase: 'CONNECTED', checking: false, rotationAttempt: 0, trafficBlocked: false, repairs: 0, sessionDown: 0, sessionUp: 0 }, via: 'helper', helperPort: 5555 } }
    pac = 'function FindProxyForURL(){return "PROXY 127.0.0.1:5555"}'
    const { Tunnel } = await import('../src/background/tunnel')
    const t = new Tunnel()
    await t.resume('wake')
    await until(() => t.status.phase === 'PROXY_DOWN', 'connect gave up for now')
    expect(t.status.message).toMatch(/needs the ResProxy helper/)
    expect(pac).toContain(BLACKHOLE)
    expect(gateClosed).toBe(true)
    expect(ops).not.toContain('proxy.clear')
  })

  it('kill switch off: a reconnect that can\'t be built disconnects (traffic direct, as the setting says)', async () => {
    settings = { ...settings, killSwitch: false }
    const { Tunnel } = await import('../src/background/tunnel')
    const t = new Tunnel()
    noAccounts = true
    await t.connect()
    expect(t.status.phase).toBe('ERROR')
    expect(t.status.message).toMatch(/kill switch is off/)
    expect(pac).toBeNull()
  })
})

describe('chains Chrome can\'t build', () => {
  it('an active chain with an exit node hop is refused, never flattened to a bare proxy', async () => {
    settings = normSettings({
      schema: 4, activeChain: 'c', chains: [{ id: 'c', name: 'home exit', hops: [hop('EXIT', { exitNode: 'n1' }), hop('PROXY', { provider: 'IPROYAL' })] }],
    })
    const { Tunnel } = await import('../src/background/tunnel')
    const t = new Tunnel()
    await t.connect(true)
    expect(t.status.phase).toBe('ERROR')
    expect(t.status.message).toMatch(/“home exit” goes through a tailnet exit node/)
    expect(pac).toBeNull()
    expect(fetched).toEqual([])
    expect(ops.filter((o) => o === 'proxy.set')).toHaveLength(1) // only the dead PAC
  })
})

describe('Restart button', () => {
  it('rebuilds without opening the gate: dead PAC first, gate closed until the new check passes', async () => {
    const { Tunnel } = await import('../src/background/tunnel')
    const t = new Tunnel()
    await t.connect(true)
    await until(() => t.status.phase === 'CONNECTED' && !t.status.trafficBlocked, 'connected and checked')
    const probe = defer()
    netHold = { generate_204: probe.p }
    const before = ops.length
    const pacs: (string | null)[] = []
    const watch = setInterval(() => pacs.push(pac), 1)
    await t.restart()
    await until(() => fetched.filter((u) => u.includes('generate_204')).length >= 2, 'new check probing')
    await sleep(30)
    clearInterval(watch)
    const after = ops.slice(before)
    expect(after[0]).toBe('gate.close')
    expect(after).not.toContain('proxy.clear')
    expect(after).not.toContain('gate.open')
    expect(pacs.every((x) => x !== null)).toBe(true)
    expect(gateClosed).toBe(true)
    expect(t.status.trafficBlocked).toBe(true)
    expect(settings.wasConnected).toBe(true)
    probe.release()
    await until(() => !gateClosed && !t.status.trafficBlocked, 'new check opened the gate')
  })

  it('a restart that can\'t be built stays blocked and retrying, even with the kill switch off', async () => {
    settings = { ...settings, killSwitch: false }
    const { Tunnel } = await import('../src/background/tunnel')
    const t = new Tunnel()
    await t.connect(true)
    await until(() => t.status.phase === 'CONNECTED' && !t.status.trafficBlocked, 'connected and checked')
    unreadable = true
    await t.restart()
    expect(t.status.phase).toBe('PROXY_DOWN')
    expect(pac).toContain(BLACKHOLE)
    expect(gateClosed).toBe(true)
    expect(settings.wasConnected).toBe(true)
  })

  it('kill switch off: a probe that fails after the restart was built still keeps traffic blocked', async () => {
    settings = { ...settings, killSwitch: false }
    const { Tunnel } = await import('../src/background/tunnel')
    const t = new Tunnel()
    await t.connect(true)
    await until(() => t.status.phase === 'CONNECTED' && !t.status.trafficBlocked, 'connected and checked')
    const dead = Promise.reject(new Error('proxy gone'))
    dead.catch(() => undefined)
    netHold = { generate_204: dead }
    const before = ops.length
    await t.restart()
    await until(() => t.status.phase === 'PROXY_DOWN', 'the new check failed')
    await sleep(30)
    expect(ops.slice(before)).not.toContain('proxy.clear')
    expect(ops.slice(before)).not.toContain('gate.open')
    expect(gateClosed).toBe(true)
    expect(settings.wasConnected).toBe(true)
  })

  it('does nothing while disconnected', async () => {
    const { Tunnel } = await import('../src/background/tunnel')
    const t = new Tunnel()
    await t.restart()
    expect(ops).toEqual([])
    expect(t.status.phase).toBe('DISCONNECTED')
  })
})

describe('log', () => {
  it('flushLog writes the pending lines at once and leaves no delayed write behind (S12)', async () => {
    const { log, flushLog } = await import('../src/background/log')
    log.info('one')
    flushLog()
    expect(session.log).toEqual([expect.stringMatching(/I one$/)])
    session = {}
    await sleep(350)
    expect(session.log).toBeUndefined()
  })

  it('a delayed write after chrome went away does not throw', async () => {
    const { log } = await import('../src/background/log')
    log.info('two')
    vi.unstubAllGlobals()
    await sleep(350) // an uncaught "chrome is not defined" would fail the run
  })
})

describe('health probe confirmation (S10)', () => {
  async function connectedWithFailingProbe() {
    settings = { ...settings, healthIntervalSec: 600 }
    const { Tunnel } = await import('../src/background/tunnel')
    const t = new Tunnel()
    await t.connect(true)
    await until(() => t.status.phase === 'CONNECTED' && !t.status.trafficBlocked, 'connected and checked')
    let failing = true
    vi.stubGlobal('fetch', (url: string) => (failing && url.includes('generate_204') ? Promise.reject(new Error('net down')) : fakeFetch(url)))
    const probes = () => fetched.length
    const back = (ms: number) => { (t as any).lastProbe = Date.now() - ms }
    return { t, heal: () => { failing = false }, back, probes }
  }

  it('one failed probe: checking again within seconds, not after the 600 s interval; two = down', async () => {
    const { t, back } = await connectedWithFailingProbe()
    back(601_000)
    await t.alarm()
    expect(t.status.phase).toBe('CONNECTED')
    expect(t.status.message).toMatch(/checking again/)
    const session = t.status.sessionId
    back(2000)
    await t.alarm() // too soon even for the confirmation
    expect(t.status.phase).toBe('CONNECTED')
    back(9000)
    await t.alarm()
    expect(t.status.phase).toBe('PROXY_DOWN')
    expect(t.status.sessionId).toBe(session) // no new session from failed probes alone
  })

  it('a confirmation that works clears the warning and changes nothing else', async () => {
    const { t, back, heal } = await connectedWithFailingProbe()
    back(601_000)
    await t.alarm()
    expect(t.status.message).toMatch(/checking again/)
    heal()
    const session = t.status.sessionId
    back(9000)
    await t.alarm()
    expect(t.status.phase).toBe('CONNECTED')
    expect(t.status.message).toBeUndefined()
    expect(t.status.trafficBlocked).toBe(false)
    expect(t.status.sessionId).toBe(session)
  })
})
