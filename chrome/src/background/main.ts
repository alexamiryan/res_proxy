// Service worker entry: event listeners (registered synchronously so they wake the worker) and the message API
// for the popup and options pages.

import { Tunnel } from './tunnel'
import {
  type Account, type AppSettings, type Provider, type ProxyType, PROVIDER_INFO, PROVIDER_LABEL, PROXY_TYPE_LABEL, emptyAccount, emptyLocation,
  emptyApiKeys, normStaticProxy, restoreSession, vpnExitImported,
} from '../core/models'
import { mergePasted, parseProxyList } from '../core/providers'
import { BALANCE_ALARM, BALANCE_PERIOD_MIN, accountsChanged, checkAlerts, importProxies, loadBalances, refreshBalances } from './balances'
import { normalizeMullvad as normMv } from '../core/vpn'
import { open as openBackup, seal } from '../core/backup'
import { type LocationCatalog, CATALOG_MAX_AGE_MS, authError, builtInCatalog, canFetch, catalogRequest, parseCatalog } from '../core/locations'
import type { BackupPreview, HelperInfo, Request, Response, UiState } from '../shared/protocol'
import { type Secrets, SecretsUnreadableError, loadPrefs, loadSecrets, loadSettings, savePrefs, updateSecrets, updateSettings } from './store'
import { maskAccount, maskApiKeys, maskVpnProfile, unmaskAccountFields, unmaskApiKeys, unmaskProxy, unmaskWgConfig } from '../core/mask'
import { probeHelper } from './helper'
import { log } from './log'

const tunnel = new Tunnel()
/** Last known helper state for the UI; probing starts the helper process briefly, so it isn't done per popup. */
let helperInfo: HelperInfo = { installed: false }
let helperCheckedAt = 0
let helperCheck: Promise<HelperInfo> | null = null
const refreshHelper = () => (helperCheck ??= probeHelper().then((h) => {
  helperInfo = h
  helperCheckedAt = Date.now()
  if (!h.installed) log.warn('helper check:', h.error ?? 'not registered')
  return h
}).finally(() => { helperCheck = null }))
void refreshHelper()

// ---------- lifecycle ----------

// A browser start and an extension reload / update both clear chrome.storage.session; their events say which it was.
chrome.runtime.onStartup.addListener(() => { void tunnel.resume('startup') })
chrome.runtime.onInstalled.addListener((d) => {
  void chrome.alarms.create('health', { periodInMinutes: 0.5 })
  void chrome.alarms.create(BALANCE_ALARM, { periodInMinutes: BALANCE_PERIOD_MIN, delayInMinutes: 1 })
  if (d.reason === 'install') void chrome.runtime.openOptionsPage()
  // After an update or reload the worker starts over with empty session storage: a connection that was on comes
  // back (connect() closes the gate and sets the dead PAC first). A Chrome update is a browser start: onStartup decides.
  if (d.reason === 'install' || d.reason === 'update') void tunnel.resume('installed')
})
// Switched off and on again in chrome://extensions: neither event above fires (Chrome 155+ has this one; resume()
// falls back to a timer on older versions).
chrome.runtime.onEnabled?.addListener(() => { void tunnel.resume('installed') })
chrome.alarms.onAlarm.addListener((a) => {
  if (a.name === 'health') { void tunnel.alarm().catch((e) => log.warn('health', e)); void reloadIfRebuilt() }
  if (a.name === BALANCE_ALARM) void refreshBalances(tunnel.apiFetch, false).catch((e) => log.warn('balances', e))
})
void chrome.alarms.get(BALANCE_ALARM).then((a) => { if (a?.periodInMinutes !== BALANCE_PERIOD_MIN) void chrome.alarms.create(BALANCE_ALARM, { periodInMinutes: BALANCE_PERIOD_MIN, delayInMinutes: 1 }) })

// Unpacked installs never update on their own: when a new build is copied over this folder, reload ourselves.
// A running connection resumes after the reload (helper mode reconnects).
let loadedBuild: string | null = null
async function buildStamp(): Promise<string | null> {
  try { return ((await (await fetch(chrome.runtime.getURL('build.json'), { cache: 'no-store' })).json()) as { built: string }).built } catch { return null }
}
void buildStamp().then((b) => { loadedBuild = b })
async function reloadIfRebuilt() {
  const self = await chrome.management?.getSelf?.().catch(() => null)
  if (self && self.installType !== 'development') return
  const now = await buildStamp()
  if (loadedBuild && now && now !== loadedBuild) {
    log.info(`new build ${now} found, reloading`)
    chrome.runtime.reload()
  }
}
void chrome.alarms.get('health').then((a) => { if (a?.periodInMinutes !== BALANCE_PERIOD_MIN) void chrome.alarms.create('health', { periodInMinutes: 0.5 }) })
// A plain worker restart (suspended and woken): carry on. With empty session storage it does nothing: then this is a
// browser start or an extension reload, and onStartup / onInstalled decide.
void tunnel.resume('wake')

// Another extension taking Chrome's proxy settings leaves tabs outside ResProxy: say so, and re-apply when it lets go.
chrome.proxy.settings.onChange.addListener((d) => { void tunnel.proxySettingsChanged(d.levelOfControl).catch((e) => log.warn('proxy settings', e)) })

// ---------- proxy auth + traffic observation ----------

chrome.webRequest.onAuthRequired.addListener(
  (details, callback) => { void tunnel.authFor(details).then((r) => callback?.(r)) },
  { urls: ['<all_urls>'] },
  ['asyncBlocking'],
)

const PROXY_ERRORS = /ERR_PROXY|ERR_TUNNEL_CONNECTION_FAILED|ERR_EMPTY_RESPONSE|ERR_CONNECTION_(RESET|CLOSED|TIMED_OUT)|ERR_TIMED_OUT/
chrome.webRequest.onErrorOccurred.addListener((d) => {
  if (d.tabId >= 0 && PROXY_ERRORS.test(d.error)) tunnel.noteRequest(false, safeHost(d.url))
}, { urls: ['<all_urls>'] })
chrome.webRequest.onCompleted.addListener((d) => {
  if (d.tabId < 0 || d.fromCache) return
  tunnel.noteRequest(true, safeHost(d.url))
  const len = Number(d.responseHeaders?.find((h) => h.name.toLowerCase() === 'content-length')?.value)
  if (Number.isFinite(len)) tunnel.noteBytes(len, safeHost(d.url))
}, { urls: ['<all_urls>'] }, ['responseHeaders'])

function safeHost(url: string) { try { return new URL(url).hostname } catch { return '' } }

// ---------- live settings ----------

let settingsTimer: ReturnType<typeof setTimeout> | null = null
let keysTimer: ReturnType<typeof setTimeout> | null = null
let lastKeys = ''
void loadSecrets().then((s) => { lastKeys = JSON.stringify(s.apiKeys) }, () => undefined)

chrome.storage.onChanged.addListener((changes, area) => {
  if (area !== 'local') return
  if (changes.settings || changes.secretsRev) {
    // Debounced, so typing in a field rebuilds once.
    if (settingsTimer) clearTimeout(settingsTimer)
    settingsTimer = setTimeout(() => {
      void tunnel.settingsChanged().catch((e) => log.error('apply settings', e))
      // Thresholds or proxies changed: re-evaluate the balance alerts with the figures already fetched.
      void checkAlerts().catch((e) => log.warn('balance alerts', e))
    }, 1500)
  }
  if (changes.secretsRev) {
    if (keysTimer) clearTimeout(keysTimer)
    keysTimer = setTimeout(async () => {
      const k = JSON.stringify((await loadSecrets().catch(() => null))?.apiKeys ?? null)
      if (k !== lastKeys) { lastKeys = k; tunnel.apiKeysChanged() }
    }, 1000)
  }
  if (changes.prefs) void tunnel.settingsChanged().catch((e) => log.error('apply settings', e))
})

// ---------- location catalogs ----------

async function catalog(provider: Provider, force: boolean): Promise<LocationCatalog> {
  const key = `catalog_${provider}`
  const cached = (await chrome.storage.local.get(key))[key] as LocationCatalog | undefined
  const account = (await loadSecrets()).accounts[provider]
  if (!canFetch(provider, account)) return builtInCatalog()
  if (!force && cached && Date.now() - cached.fetchedAt < CATALOG_MAX_AGE_MS) return { ...cached, source: 'CACHED' }
  try {
    const { url, headers } = catalogRequest(provider, account!)
    const r = await tunnel.apiFetch(url, { headers })
    if (r.status === 401 || r.status === 403) throw new Error(authError(provider, account!))
    if (!r.ok) throw new Error(`${PROVIDER_LABEL[provider]} API error ${r.status}`)
    const countries = parseCatalog(provider, await r.text())
    if (countries.length === 0) throw new Error('The provider returned no locations')
    const c: LocationCatalog = { countries, source: 'LIVE', fetchedAt: Date.now() }
    await chrome.storage.local.set({ [key]: c })
    return c
  } catch (e) {
    return { ...(cached ?? builtInCatalog()), error: (e as Error).message || 'Could not load locations' }
  }
}

// ---------- backup ----------

async function exportBackup(passphrase: string, shareMullvadDevice: boolean): Promise<string> {
  if (passphrase.length < 8) throw new Error('Use a passphrase of at least 8 characters')
  const s = await loadSettings()
  const secrets = await loadSecrets()
  return seal({
    version: 1,
    createdAt: Date.now(),
    // Connection state is left out so the other side starts disconnected.
    settings: { ...s, wasConnected: false, sessionId: '' },
    accounts: Object.values(secrets.accounts),
    chain: null,
    apiKeys: secrets.apiKeys,
    vpnProfiles: secrets.vpnProfiles,
    // The Mullvad device key stays per install; the other side registers its own.
    mullvadNumber: secrets.mullvad?.number ?? '',
    mullvadDevice: shareMullvadDevice ? secrets.mullvad?.device ?? null : null,
  }, passphrase)
}

async function importBackup(text: string, passphrase: string) {
  const b = await openBackup(text, passphrase)
  // Backups from before VPN profiles carry a single `chain`.
  const legacy = b.vpnProfiles.length === 0 && b.chain?.config.trim()
    ? { id: Math.random().toString(36).slice(2, 10), name: b.chain.name, config: b.chain.config } : null
  const mullvadNumber = normMv(b.mullvadNumber)
  const shared = mullvadNumber ? b.mullvadDevice : null
  // Adopting a shared device: this install's own one (if different) is removed to free its slot.
  const own = (await loadSecrets().catch(() => null))?.mullvad ?? null
  if (shared && own?.number === mullvadNumber && own.device && own.device.id !== shared.id) {
    await tunnel.removeMullvadDevice(own.device.id, mullvadNumber).catch((e) => log.warn('remove old Mullvad device', e))
  }
  await saveSecrets((x) => ({
    accounts: Object.fromEntries(b.accounts.map((a) => [a.provider, a])),
    apiKeys: b.apiKeys,
    vpnProfiles: b.vpnProfiles.length ? b.vpnProfiles : legacy ? [legacy] : [],
    // Keeps this install's Mullvad device when the number is unchanged.
    mullvad: !mullvadNumber ? null
      : shared ? { number: mullvadNumber, expiry: x.mullvad?.number === mullvadNumber ? x.mullvad.expiry : '', device: shared }
        : x.mullvad?.number === mullvadNumber ? x.mullvad : { number: mullvadNumber, expiry: '', device: null },
  }), true)
  await updateSettings((cur) => {
    const exit = legacy && !b.settings.vpnExit ? vpnExitImported(legacy.id) : b.settings.vpnExit
    // Keep whether this browser is connected right now.
    // Each device picks its own ISP / mobile IP: keep this one's choice while it names an imported proxy of that product.
    const acc = b.accounts.filter((a) => a.provider === b.settings.provider).pop()
    const keepId = !!cur.proxyId && !!acc?.proxies.some((p) => p.type === b.settings.proxyType && p.id === cur.proxyId)
    return { ...b.settings, wasConnected: cur.wasConnected, sessionId: '', vpnExit: exit, proxyId: keepId ? cur.proxyId : b.settings.proxyId }
  })
  for (const a of b.accounts) if (PROVIDER_INFO[a.provider].locations) void catalog(a.provider, true)
  void refreshBalances(tunnel.apiFetch, true).catch((e) => log.warn('balances', e))
}

// ---------- state for the UI ----------

async function uiState(): Promise<UiState> {
  // A failed check isn't final (installed later, or the first start was slow): re-check when the UI opens.
  if (!helperInfo.installed && tunnel.status.via !== 'helper' && Date.now() - helperCheckedAt > 10_000) await refreshHelper()
  let secretsError: string | undefined
  const readSecrets = loadSecrets().catch((e): Secrets => {
    if (!(e instanceof SecretsUnreadableError)) throw e
    secretsError = e.message
    return { accounts: {}, apiKeys: emptyApiKeys(), vpnProfiles: [], mullvad: null }
  })
  const [settings, secrets, prefs, { usage }, balances] = await Promise.all([
    loadSettings(), readSecrets, loadPrefs(), chrome.storage.local.get('usage'), loadBalances(),
  ])
  const m = secrets.mullvad
  // Pages get placeholders for every secret (see UiState).
  const accounts: UiState['accounts'] = {}
  for (const [k, a] of Object.entries(secrets.accounts)) if (a) accounts[k as Provider] = maskAccount(a)
  return {
    settings, prefs, secretsError,
    accounts,
    apiKeys: maskApiKeys(secrets.apiKeys),
    vpnProfiles: secrets.vpnProfiles.map(maskVpnProfile),
    mullvad: m ? { number: m.number, expiry: m.expiry, deviceName: m.device?.name ?? '', deviceId: m.device?.id ?? '', signedOut: !!m.signedOut } : null,
    usage: (usage ?? {}) as UiState['usage'],
    balances,
    helper: tunnel.status.via === 'helper' ? { ...helperInfo, installed: true } : helperInfo,
    extensionId: chrome.runtime.id,
  }
}

async function selectProvider(provider: Provider) {
  await updateSettings((s): AppSettings => {
    if (s.provider === provider) return s
    const saved = { ...s.savedLocations, [s.provider]: s.location }
    return restoreSession({ ...s, provider, savedLocations: saved, location: saved[provider] ?? emptyLocation() })
  })
  await tunnel.applyLocation()
}

/** Provider + proxy type (+ ISP / mobile proxy); a running connection switches to it. */
async function selectProxy(provider: Provider, proxyType: ProxyType, proxyId?: string) {
  if (!PROVIDER_INFO[provider].types.includes(proxyType)) throw new Error(`${PROVIDER_LABEL[provider]} has no ${PROXY_TYPE_LABEL[proxyType]} proxies`)
  await updateSettings((s): AppSettings => {
    let x = s
    if (s.provider !== provider) {
      const saved = { ...s.savedLocations, [s.provider]: s.location }
      x = restoreSession({ ...s, provider, savedLocations: saved, location: saved[provider] ?? emptyLocation() })
    }
    return { ...x, proxyType, proxyId: proxyId ?? (s.provider === provider && s.proxyType === proxyType ? s.proxyId : '') }
  })
  await tunnel.applyLocation()
}

/**
 * A save that may change accounts: a provider whose account is another one afterwards loses its saved balance (and
 * its refresh under way), which belonged to the earlier account.
 */
async function saveSecrets(fn: (s: Secrets) => Secrets, replaceUnreadable = false): Promise<Secrets> {
  const before = await loadSecrets().catch(() => null)
  const after = await updateSecrets(fn, replaceUnreadable)
  await accountsChanged(before?.accounts ?? {}, after.accounts).catch((e) => log.warn('balances', e))
  return after
}

async function updateAccount(provider: Provider, fn: (a: Account) => Account) {
  await saveSecrets((x) => ({ ...x, accounts: { ...x.accounts, [provider]: fn(x.accounts[provider] ?? emptyAccount(provider)) } }))
}

async function addProxies(provider: Provider, type: ProxyType, text: string): Promise<number> {
  if (type === 'RESIDENTIAL' || !PROVIDER_INFO[provider].types.includes(type)) throw new Error(`${PROVIDER_LABEL[provider]} has no ${PROXY_TYPE_LABEL[type]} proxies`)
  const list = parseProxyList(text, provider, type)
  if (!list.length) throw new Error('No proxy found. Use one per line: host:port:user:pass, user:pass@host:port or socks5://user:pass@host:port')
  await updateAccount(provider, (a) => ({ ...a, proxies: mergePasted(a.proxies, list) }))
  return list.length
}

// ---------- message API ----------

async function handle(req: Request): Promise<unknown> {
  switch (req.type) {
    case 'state': return uiState()
    case 'connect': await tunnel.connect(true); return null
    case 'disconnect': await tunnel.disconnect(); return null
    case 'restart': await tunnel.restart(); return null
    case 'rotate': await tunnel.rotate(); return null
    case 'recheck': tunnel.recheck(); return null
    case 'applyLocation':
      await updateSettings((s) => restoreSession({ ...s, savedLocations: { ...s.savedLocations, [s.provider]: s.location } }))
      await tunnel.applyLocation()
      return null
    case 'updateSettings': await updateSettings((s) => ({ ...s, ...req.patch })); return null
    case 'selectProvider': await selectProvider(req.provider); return null
    case 'saveAccount':
      await saveSecrets((x) => ({ ...x, accounts: { ...x.accounts, [req.account.provider]: unmaskAccountFields(req.account, x.accounts[req.account.provider]) } }))
      return null
    case 'patchAccount': {
      const { proxies: _p, provider: _v, ...fields } = req.patch as Partial<Account>
      await updateAccount(req.provider, (a) => ({ ...a, ...unmaskAccountFields(fields, a) }))
      return null
    }
    case 'selectProxy': await selectProxy(req.provider, req.proxyType, req.proxyId); return null
    case 'addProxies': return addProxies(req.provider, req.proxyType, req.text)
    case 'saveProxy': {
      const p = normStaticProxy(req.proxy)
      if (!p || !p.host.trim()) throw new Error('Enter the proxy host')
      if (!p.httpPort && !p.socksPort) throw new Error('Enter an HTTP or SOCKS5 port')
      await updateAccount(req.provider, (a) => {
        const i = a.proxies.findIndex((x) => x.id === p.id)
        const q = unmaskProxy(p, a.proxies[i])
        return { ...a, proxies: i < 0 ? [...a.proxies, q] : a.proxies.map((x, j) => (j === i ? q : x)) }
      })
      return null
    }
    case 'deleteProxy': await updateAccount(req.provider, (a) => ({ ...a, proxies: a.proxies.filter((x) => x.id !== req.id) })); return null
    case 'importProxies': {
      const n = await importProxies(tunnel.apiFetch, req.provider)
      void refreshBalances(tunnel.apiFetch, true).catch(() => undefined)
      return n
    }
    case 'refreshBalances': return refreshBalances(tunnel.apiFetch, req.force !== false)
    case 'deleteAccount':
      await saveSecrets((x) => { const a = { ...x.accounts }; delete a[req.provider]; return { ...x, accounts: a } })
      return null
    case 'saveApiKeys': await updateSecrets((x) => ({ ...x, apiKeys: unmaskApiKeys(req.keys, x.apiKeys) })); return null
    case 'saveVpnProfile':
      await updateSecrets((x) => {
        const old = x.vpnProfiles.find((p) => p.id === req.profile.id)
        const profile = { ...req.profile, config: unmaskWgConfig(req.profile.config, old?.config) }
        return { ...x, vpnProfiles: [...x.vpnProfiles.filter((p) => p.id !== req.profile.id), profile] }
      })
      return null
    case 'deleteVpnProfile':
      await updateSecrets((x) => ({ ...x, vpnProfiles: x.vpnProfiles.filter((p) => p.id !== req.id) }))
      await updateSettings((s) => (s.vpnExit === vpnExitImported(req.id) ? { ...s, vpnExit: '', chainEnabled: false } : s))
      return null
    case 'setMullvad': {
      const n = normMv(req.number)
      await updateSecrets((x) => ({ ...x, mullvad: !n ? null : x.mullvad?.number === n ? x.mullvad : { number: n, expiry: '', device: null } }))
      return null
    }
    case 'mullvadLogin': { const a = await tunnel.mullvadLogin(); return { expiry: a.expiry, deviceName: a.device?.name ?? '' } }
    case 'removeMullvad': await tunnel.removeMullvad(); return null
    case 'mullvadDevices': return tunnel.mullvadDevices(req.number)
    case 'mullvadVerify': return tunnel.verifyMullvadDevice()
    case 'mullvadSignOutHere': await tunnel.signOutMullvadHere(); return null
    case 'removeMullvadDevice': await tunnel.removeMullvadDevice(req.id, req.number); return null
    case 'mullvadRelays': return tunnel.mullvadRelays(!!req.force)
    case 'catalog': return catalog(req.provider, !!req.force)
    case 'latency': return tunnel.latency()
    case 'savePrefs': await savePrefs(req.prefs); return null
    case 'resetUsage': await chrome.storage.local.remove('usage'); return null
    case 'helperInfo': return refreshHelper()
    case 'exportBackup': return exportBackup(req.passphrase, !!req.shareMullvadDevice)
    case 'openBackup': {
      const b = await openBackup(req.text, req.passphrase)
      const preview: BackupPreview = {
        createdAt: b.createdAt, accounts: b.accounts.length, vpnProfiles: b.vpnProfiles.length + (b.chain?.config ? 1 : 0),
        mullvad: !!b.mullvadNumber, provider: b.settings.provider, mullvadDevice: b.mullvadDevice?.name || undefined,
      }
      return preview
    }
    case 'importBackup': await importBackup(req.text, req.passphrase); return null
    case 'resetSecrets':
      await saveSecrets(() => ({ accounts: {}, apiKeys: emptyApiKeys(), vpnProfiles: [], mullvad: null }), true)
      return null
    case 'openExtensionPage': await chrome.tabs.create({ url: `chrome://extensions/?id=${chrome.runtime.id}` }); return null
  }
}

chrome.runtime.onMessage.addListener((req: Request, sender, sendResponse) => {
  // Only our own pages talk to the worker.
  if (sender.id !== chrome.runtime.id || (sender.url && !sender.url.startsWith(chrome.runtime.getURL('')))) return false
  handle(req).then(
    (value) => sendResponse({ ok: true, value } satisfies Response),
    (e: unknown) => sendResponse({ ok: false, error: (e as Error)?.message || String(e) } satisfies Response),
  )
  return true
})
