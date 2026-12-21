// Real-browser checks of the audit findings (Brave, temp profile, headless). node real.mjs
import { chromium } from '../chrome/node_modules/playwright-core/index.mjs'
import http from 'node:http'
import { mkdtempSync, rmSync } from 'node:fs'
import { join, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'

const here = dirname(fileURLToPath(import.meta.url))
const ext = join(here, '..', 'chrome', 'dist', 'extension')
const exe = process.env.BROWSER ?? '/Applications/Brave Browser.app/Contents/MacOS/Brave Browser'
const profile = mkdtempSync(join(here, 'profile-'))
const seen = []
// Fake upstream proxy: answers every plain-HTTP request itself, refuses CONNECT (so the IP check can't finish).
const proxy = http.createServer((req, res) => {
  seen.push(req.url)
  if (req.url.startsWith('http://sw.evil.test:18081/')) { // a "public" site with a service worker, reached through the proxy
    const path = new URL(req.url).pathname
    if (path === '/sw.js') { res.writeHead(200, { 'content-type': 'text/javascript' }); res.end('self.addEventListener("fetch",(e)=>e.respondWith(fetch(e.request)))'); return }
    res.writeHead(200, { 'content-type': 'text/html' }); res.end('<title>SITE via proxy ' + path + '</title>site via proxy ' + path); return
  }
  if (req.url.includes('generate_204')) { setTimeout(() => { res.writeHead(204); res.end() }, slowProbe ? 12000 : 0); return }
  res.writeHead(200, { 'content-type': 'text/plain', 'access-control-allow-origin': '*' }); res.end('via-proxy ' + req.url)
})
proxy.on('connect', (req, sock) => { seen.push('CONNECT ' + req.url); sock.end('HTTP/1.1 502 Bad Gateway\r\n\r\n') })
await new Promise((r) => proxy.listen(18080, '127.0.0.1', r))
// A LAN web server with a page service worker.
const lanSeen = []
const lan = http.createServer((req, res) => {
  lanSeen.push(req.url)
  if (req.url === '/sw.js') { res.writeHead(200, { 'content-type': 'text/javascript' }); res.end('self.addEventListener("install",()=>self.skipWaiting());self.addEventListener("activate",(e)=>e.waitUntil(clients.claim()))' + ((req.headers.host ?? '').startsWith('sw.evil.test') ? ';self.addEventListener("fetch",(e)=>e.respondWith(fetch(e.request)))' : '')); return }
  res.writeHead(200, { 'content-type': 'text/html' }); res.end('<title>LAN page</title><script>navigator.serviceWorker.register("/sw.js")</script>lan')
})
await new Promise((r) => lan.listen(18081, '127.0.0.1', r))

const launch = () => chromium.launchPersistentContext(profile, {
  executablePath: exe, headless: true,
  args: [`--disable-extensions-except=${ext}`, `--load-extension=${ext}`, '--host-resolver-rules=MAP gw.proxy.test 127.0.0.1, MAP *.evil.test 127.0.0.1', '--unsafely-treat-insecure-origin-as-secure=http://sw.evil.test:18081'],
})
let ctx = await launch()
let slowProbe = false
const out = (k, v) => console.log(`${k}: ${typeof v === 'string' ? v : JSON.stringify(v)}`)
try {
  let sw = ctx.serviceWorkers().find((w) => w.url().startsWith('chrome-extension://')) ?? await ctx.waitForEvent('serviceworker', { timeout: 15000 })
  const id = new URL(sw.url()).host
  out('extension id', id)
  const openUi = async () => { const p = await ctx.newPage(); await p.goto(`chrome-extension://${id}/options.html`); return p }
  let ui = await openUi()
  const send = async (req) => { const r = await ui.evaluate((q) => chrome.runtime.sendMessage(q), req); if (!r?.ok) throw new Error(`${req.type}: ${r?.error}`); return r.value }
  const status = () => ui.evaluate(async () => (await chrome.storage.session.get('runtime')).runtime?.status)
  const waitFor = async (pred, what, ms = 40000) => { const end = Date.now() + ms; let s; while (Date.now() < end) { s = await status(); if (s && pred(s)) return s; await new Promise((r) => setTimeout(r, 300)) } throw new Error(`timeout ${what}: ${JSON.stringify(s)}`) }

  // Page service worker registered while disconnected.
  const lanTab = await ctx.newPage()
  await lanTab.goto('http://127.0.0.1:18081/')
  await lanTab.evaluate(() => navigator.serviceWorker.ready.then(() => true))
  const pageSw = ctx.serviceWorkers().find((w) => w.url().includes('18081')) ?? await ctx.waitForEvent('serviceworker', { timeout: 10000 })

  const site = await ctx.newPage()
  await site.goto('http://sw.evil.test:18081/')
  await site.evaluate(() => navigator.serviceWorker.ready.then(() => true))
  await site.reload()
  out('0 site controlled by its service worker', await site.evaluate(() => !!navigator.serviceWorker.controller))
  const st0 = await send({ type: 'state' })
  await send({ type: 'saveAccount', account: { provider: 'GENERIC', username: 'u', password: 'p', apiToken: '', apiLogin: '', apiPassword: '', apiToken2: '', proxies: [] } })
  await send({ type: 'selectProvider', provider: 'GENERIC' })
  await send({ type: 'updateSettings', patch: { connection: { ...st0.settings.connection, protocol: 'HTTP', gateways: { GENERIC: { host: 'gw.proxy.test', port: 18080 } } }, recheckOnConnect: true, bypassLan: true, killSwitch: true, autoConnect: true } })
  await send({ type: 'savePrefs', prefs: { useHelper: false } })
  await send({ type: 'connect' })
  let s = await waitFor((x) => x.phase === 'CONNECTED' && !x.checking && x.trafficBlocked && /Couldn't check/.test(x.message ?? ''), 'gate closed, check failed')
  out('1 state', `${s.phase}, trafficBlocked=${s.trafficBlocked}, "${s.message}"`)

  // 2. gate closed: subresource requests from a tab
  const tryFetch = (u) => ui.evaluate((url) => fetch(url).then((r) => r.text(), (e) => 'BLOCKED ' + e.message), u)
  out('2a tab fetch http://plain.evil.test/a   (expect blocked)', await tryFetch('http://plain.evil.test/a'))
  out('2b tab fetch http://10.evil.test/b      (LAN-regex prefix)', await tryFetch('http://10.evil.test/b'))
  out('2c tab fetch http://localhost.evil.test/c', await tryFetch('http://localhost.evil.test/c'))
  // 3. main-frame navigation to a LAN address with LAN bypass on
  const t3 = await ctx.newPage()
  await t3.goto('http://127.0.0.1:18081/?nav').catch((e) => out('3 goto error', e.message.split('\n')[0]))
  out('3 LAN main-frame while gate closed lands on', t3.url())
  // 4. a web page's service worker (tabId -1) while the gate is closed
  out('4 page service worker fetch http://plain.evil.test/sw', await pageSw.evaluate(() => fetch('http://plain.evil.test/sw').then((r) => r.text(), (e) => 'BLOCKED ' + e.message)))

  // 4b. an open page of a site with a fetch-handling service worker, and a new navigation to it, gate closed
  out('4b open SW-controlled page: fetch("/data")', await site.evaluate(() => fetch('/data').then((r) => r.text(), (e) => 'BLOCKED ' + e.message)))
  const t4 = await ctx.newPage()
  await t4.goto('http://sw.evil.test:18081/page2').catch((e) => out('4b goto error', e.message.split('\n')[0]))
  out('4b new navigation to the SW-controlled site lands on', [t4.url(), await t4.title().catch(() => '')])
  const t4c = await ctx.newPage()
  await t4c.goto('http://plain.evil.test/page').catch(() => undefined)
  out('4c (control) navigation to a site without SW lands on', t4c.url())
  // 5. reload while connected with an open gate
  await send({ type: 'disconnect' })
  await send({ type: 'updateSettings', patch: { recheckOnConnect: false } })
  await send({ type: 'connect' })
  s = await waitFor((x) => x.phase === 'CONNECTED' && !x.trafficBlocked, 'connected, gate open')
  out('5a before reload', { phase: s.phase, proxy: (await ui.evaluate(() => chrome.proxy.settings.get({}))).levelOfControl, wasConnected: (await send({ type: 'state' })).settings.wasConnected })
  // 5x. an off-the-record (incognito) context while connected; the extension is not allowed in incognito
  try {
    const cdp = ctx.browser() ? await ctx.browser().newBrowserCDPSession() : await ctx.newCDPSession(ui)
    out('5x allowed in incognito', await ui.evaluate(() => chrome.extension.isAllowedIncognitoAccess()))
    const { browserContextId } = await cdp.send('Target.createBrowserContext')
    await cdp.send('Target.createTarget', { url: 'http://plain.evil.test:18081/incog', browserContextId })
    const reg = await ctx.newPage(); await reg.goto('http://plain.evil.test:18081/regular').catch(() => undefined)
    await new Promise((r) => setTimeout(r, 2500))
    out('5x regular tab     → proxy saw it / went direct', [seen.some((u) => u.includes('/regular')), lanSeen.includes('/regular')])
    out('5x incognito tab   → proxy saw it / went direct', [seen.some((u) => u.includes('/incog')), lanSeen.includes('/incog')])
  } catch (e) { out('5x incognito check failed', e.message.split('\n')[0]) }
  const mgmt = await ctx.newPage()
  await mgmt.goto('chrome://extensions/')
  out('5 developer mode on', await mgmt.evaluate(() => chrome.developerPrivate.updateProfileConfiguration({ inDeveloperMode: true }).then(() => 'ok', (e) => 'ERR ' + e.message)))
  await new Promise((r) => setTimeout(r, 1000))
  out('5 state before reload', await mgmt.evaluate((id) => chrome.developerPrivate.getExtensionInfo(id).then((i) => ({ state: i.state, disableReasons: i.disableReasons })), id))
  out('5 reload via extensions page', await mgmt.evaluate((id) => chrome.developerPrivate.reload(id, { failQuietly: true }).then(() => 'ok', (e) => 'ERR ' + e.message), id))
  await new Promise((r) => setTimeout(r, 5000))
  out('5 extension state', await mgmt.evaluate((id) => chrome.developerPrivate.getExtensionInfo(id).then((i) => ({ state: i.state, disableReasons: i.disableReasons, errors: (i.manifestErrors||[]).length + (i.runtimeErrors||[]).length })), id))
  out('5 service workers after reload', ctx.serviceWorkers().map((w) => w.url()))
  for (let i = 0; ; i++) { try { ui = await openUi(); break } catch (e) { if (i > 20) throw e; await new Promise((r) => setTimeout(r, 1000)) } }
  const after = await ui.evaluate(async () => ({
    proxy: (await chrome.proxy.settings.get({})).levelOfControl,
    proxyMode: (await chrome.proxy.settings.get({})).value?.mode,
    sessionRuntime: (await chrome.storage.session.get('runtime')).runtime?.status?.phase ?? '(none)',
    gateRules: (await chrome.declarativeNetRequest.getSessionRules()).length,
    log: ((await chrome.storage.session.get('log')).log ?? []).slice(-6),
  }))
  after.wasConnected = (await send({ type: 'state' })).settings.wasConnected
  out('5b 5 s after the extension reload', after)
  const t5 = await ctx.newPage()
  const before = seen.length
  await t5.goto('http://plain.evil.test/after-reload').catch(() => undefined)
  out('5c tab load after reload reached the proxy', seen.slice(before).some((u) => u.includes('after-reload')))
  out('5c tab url / body', [t5.url(), await t5.evaluate(() => document.body?.innerText?.slice(0, 80)).catch(() => '')])

} catch (e) {
  console.error('ERROR', e)
} finally {
  await ctx.close().catch(() => undefined)
  proxy.close(); lan.close()
  rmSync(profile, { recursive: true, force: true })
}
process.exit(0)
