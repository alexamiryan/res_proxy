// Audit repro tests for background/tunnel.ts with a fake `chrome` and in-memory store.
// Every fake chrome call takes one macrotask (uniform latency); `ops` is the order Chrome receives them.
// Run: npx vitest run test/audit-tunnel.test.ts
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { type AppSettings, defaultSettings, emptyAccount, emptyApiKeys, normSettings, reconcile } from '../src/core/models'

let settings: AppSettings
let noAccounts = false
let vpnProfiles: { id: string; name: string; config: string }[] = []
let useHelper = false
const secrets = () => ({
  accounts: noAccounts ? {} : { IPROYAL: { ...emptyAccount('IPROYAL'), username: 'u', password: 'p' } },
  apiKeys: emptyApiKeys(), vpnProfiles, mullvad: null,
})
const tick = () => new Promise((r) => setTimeout(r, 1))

vi.mock('../src/background/store', () => ({
  loadSettings: async () => { await tick(); return normSettings(JSON.parse(JSON.stringify(settings))) },
  updateSettings: async (fn: (s: AppSettings) => AppSettings) => { await tick(); settings = reconcile(settings, fn(settings)); await tick(); return settings },
  loadSecrets: async () => { await tick(); return secrets() },
  updateSecrets: async () => secrets(),
  loadPrefs: async () => { await tick(); return { useHelper, webRtcProtection: true } },
  addUsage: async () => undefined,
}))

let ops: string[]
let session: Record<string, unknown>
let gateClosed: boolean
let pac: string | null
let hold: Record<string, Promise<void>>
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
      local: { get: async () => ({}), set: async () => undefined },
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

/** Network as seen through the proxy: probe 204, IP echo = `exitIp`, reputation sources clean. `gates` hold a URL back. */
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

beforeEach(() => {
  settings = { ...defaultSettings() }
  noAccounts = false; vpnProfiles = []; useHelper = false
  ops = []; session = {}; gateClosed = false; pac = null; hold = {}; netHold = {}; fetched = []; exitIp = '198.51.100.1'
  vi.stubGlobal('chrome', fakeChrome())
  vi.stubGlobal('fetch', fakeFetch)
  vi.resetModules()
})
afterEach(() => vi.unstubAllGlobals())

describe('tunnel', () => {
  it('extension reload / update: session state is gone, so resume(false) clears the proxy and opens the gate although wasConnected is true', async () => {
    // State after chrome.runtime.reload() or an update while connected: chrome.storage.session is empty (Chrome clears
    // it when an extension is reloaded or updated), settings still say the user is connected, Chrome still has our PAC.
    settings = { ...settings, wasConnected: true, autoConnect: true, killSwitch: true }
    pac = 'function FindProxyForURL(){return "PROXY gw:1"}'; gateClosed = false
    const { Tunnel } = await import('../src/background/tunnel')
    const t = new Tunnel()
    await t.resume(false) // main.ts top level and onInstalled both call this
    expect(ops).toContain('proxy.clear')
    expect(pac).toBeNull() // traffic is direct now
    expect(t.status.phase).toBe('DISCONNECTED')
    expect(settings.wasConnected).toBe(true) // …and nothing reconnects: resume(false) never auto-connects
    await new Promise((r) => setTimeout(r, 100))
    expect(ops).not.toContain('proxy.set')
  })

  it('browser start with auto-connect: the top-level resume(false) removes the gate that connect() just closed', async () => {
    settings = { ...settings, wasConnected: true, autoConnect: true }
    netHold = { generate_204: defer().p } // freeze at the first probe: upstream is up, IP not checked yet
    const { Tunnel } = await import('../src/background/tunnel')
    const t = new Tunnel()
    void t.resume(false) // main.ts:66, at script evaluation
    void t.resume(true) // main.ts:34, onStartup, dispatched right after
    await until(() => fetched.some((u) => u.includes('generate_204')), 'first probe')
    await new Promise((r) => setTimeout(r, 30))
    console.log('startup ops:', ops.join(' → '))
    expect(ops.indexOf('gate.close')).toBeGreaterThanOrEqual(0)
    expect(ops.lastIndexOf('gate.open')).toBeGreaterThan(ops.indexOf('gate.close'))
    expect(pac).toContain('PROXY geo.iproyal.com:12321') // tabs reach the proxy…
    expect(gateClosed).toBe(false) // …with no gate rules, before any IP check
    expect(t.status.trafficBlocked).toBe(true) // while the status (and badge) say blocked
    expect(t.status.exitIp).toBeUndefined()
  })

  it('a check that was already running opens the gate in the middle of New IP (and after it, until the new check gets to the IP)', async () => {
    const { Tunnel } = await import('../src/background/tunnel')
    const t = new Tunnel()
    const rep = defer()
    netHold = { 'ipapi.is': rep.p } // the first check waits for a slow reputation source
    await t.connect()
    await until(() => fetched.some((u) => u.includes('ipapi.is')), 'first check reaches the reputation sources')
    expect(gateClosed).toBe(true)
    const session1 = t.status.sessionId

    // User clicks New IP while "Checking the IP…". Freeze the switch at Chrome's auth-cache clearing.
    const cache = defer()
    hold = { 'authcache.clear': cache.p }
    const rotating = t.rotate()
    await until(() => ops.includes('authcache.clear'), 'switchSession under way')
    expect(t.status.phase).toBe('ROTATING')
    expect(gateClosed).toBe(true)

    rep.release() // the old check finishes: CLEAN for the old IP
    await until(() => !gateClosed && !t.status.trafficBlocked, 'stale check opened the gate')
    expect(t.status.phase).toBe('ROTATING')
    expect(t.status.trafficBlocked).toBe(false)
    expect(t.status.report?.ip).toBe('198.51.100.1')

    // The switch completes with a new session = a new, unchecked exit IP; hold its probe.
    exitIp = '203.0.113.99'
    netHold = { generate_204: defer().p }
    cache.release()
    await rotating
    expect(t.status.sessionId).not.toBe(session1)
    expect(pac).toContain('PROXY geo.iproyal.com:12321')
    expect(t.status.phase).toBe('CONNECTED')
    expect(t.status.trafficBlocked).toBe(false) // blocked.html tabs continue now
    expect(gateClosed).toBe(false) // gate open, new IP never checked
    console.log('rotate ops:', ops.join(' → '))
  })

  it('reconnect paths treat a config error as final: proxy cleared with the kill switch on (accounts unreadable)', async () => {
    const { Tunnel } = await import('../src/background/tunnel')
    const t = new Tunnel()
    await t.connect()
    await until(() => t.status.phase === 'CONNECTED' && !t.status.trafficBlocked, 'connected and checked')
    expect(settings.killSwitch).toBe(true)
    // What store.loadSecrets returns when the blob can't be decrypted (it swallows the error): no accounts.
    noAccounts = true
    await t.connect() // what guard() / repair() / resume() call
    expect(t.status.phase).toBe('ERROR')
    expect(pac).toBeNull() // direct
    expect(gateClosed).toBe(false)
  })

  it('worker restart in helper mode with a VPN chain, helper not starting: proxy cleared, traffic direct', async () => {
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
    await t.resume(false)
    await until(() => t.status.phase === 'ERROR', 'connect gave up')
    expect(t.status.message).toMatch(/needs the ResProxy helper/)
    expect(pac).toBeNull() // was blocked (dead local port); now direct
  })
})
