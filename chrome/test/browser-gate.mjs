// Real-browser checks of the traffic gate and resume fixes (December 2026 audit: A4, A5, F1, F4, F5, L5). Loads
// dist/extension into a Chromium-based browser with a throwaway profile (headless) against a fake local proxy; no
// Go, no internet. Branded Chrome ignores --load-extension: use Playwright's Chromium or Brave.
//   node build.mjs && BROWSER="/Applications/Brave Browser.app/Contents/MacOS/Brave Browser" node test/browser-gate.mjs
import { chromium } from 'playwright-core'
import http from 'node:http'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

const root = dirname(dirname(fileURLToPath(import.meta.url)))
const ext = join(root, 'dist', 'extension')
const exe = process.env.BROWSER ?? process.env.CHROMIUM
if (!exe) throw new Error('Set BROWSER to a Chromium / Brave executable')
const profile = mkdtempSync(join(tmpdir(), 'resproxy-gate-'))

// Fake upstream proxy: answers plain-HTTP requests itself, refuses CONNECT (so the IP check can't finish).
const seen = []
/** A "public" site with a fetch-handling service worker (reached directly while disconnected, else via the proxy). */
function swSite(path, res) {
  if (path === '/sw.js') { res.writeHead(200, { 'content-type': 'text/javascript' }); res.end('self.addEventListener("install",()=>self.skipWaiting());self.addEventListener("activate",(e)=>e.waitUntil(clients.claim()));self.addEventListener("fetch",(e)=>e.respondWith(fetch(e.request)))'); return }
  res.writeHead(200, { 'content-type': 'text/html' }); res.end(`<title>SITE ${path}</title><script>navigator.serviceWorker.register("/sw.js")</script>site ${path}`)
}
const proxy = http.createServer((req, res) => {
  seen.push(req.url)
  if (req.url.startsWith('http://sw.evil.test:18081/')) { swSite(new URL(req.url).pathname, res); return }
  if (req.url.includes('generate_204')) { res.writeHead(204); res.end(); return }
  res.writeHead(200, { 'content-type': 'text/plain', 'access-control-allow-origin': '*' }); res.end('via-proxy ' + req.url)
})
proxy.on('connect', (req, sock) => { seen.push('CONNECT ' + req.url); sock.end('HTTP/1.1 502 Bad Gateway\r\n\r\n') })
await new Promise((r) => proxy.listen(18080, '127.0.0.1', r))
// A LAN web server.
const lanSeen = []
const lan = http.createServer((req, res) => {
  lanSeen.push(req.url)
  if ((req.headers.host ?? '').startsWith('sw.evil.test')) { swSite(req.url.split('?')[0], res); return }
  res.writeHead(200, { 'content-type': 'text/html' }); res.end('<title>LAN page</title>lan')
})
await new Promise((r) => lan.listen(18081, '127.0.0.1', r))

const ctx = await chromium.launchPersistentContext(profile, {
  executablePath: exe, headless: true,
  args: [`--disable-extensions-except=${ext}`, `--load-extension=${ext}`, '--host-resolver-rules=MAP gw.proxy.test 127.0.0.1, MAP *.evil.test 127.0.0.1',
    '--unsafely-treat-insecure-origin-as-secure=http://sw.evil.test:18081'],
})
let failures = 0
const check = (ok, what, detail) => { console.log(`${ok ? 'PASS' : 'FAIL'} ${what}${detail !== undefined ? ` — ${typeof detail === 'string' ? detail : JSON.stringify(detail)}` : ''}`); if (!ok) failures++ }
const sleep = (ms) => new Promise((r) => setTimeout(r, ms))

try {
  const sw = ctx.serviceWorkers().find((w) => w.url().startsWith('chrome-extension://')) ?? await ctx.waitForEvent('serviceworker', { timeout: 15000 })
  const id = new URL(sw.url()).host
  const openUi = async () => { const p = await ctx.newPage(); await p.goto(`chrome-extension://${id}/options.html`); return p }
  let ui = await openUi()
  const send = async (req) => { const r = await ui.evaluate((q) => chrome.runtime.sendMessage(q), req); if (!r?.ok) throw new Error(`${req.type}: ${r?.error}`); return r.value }
  const status = () => ui.evaluate(async () => (await chrome.storage.session.get('runtime')).runtime?.status)
  const waitFor = async (pred, what, ms = 40000) => { const end = Date.now() + ms; let s; while (Date.now() < end) { s = await status(); if (s && pred(s)) return s; await sleep(300) } throw new Error(`timeout ${what}: ${JSON.stringify(s)}`) }

  // A site whose service worker is installed while disconnected.
  const site = await ctx.newPage()
  await site.goto('http://sw.evil.test:18081/')
  await site.evaluate(() => navigator.serviceWorker.ready.then(() => true))
  await site.reload()
  const pageSw = ctx.serviceWorkers().find((w) => w.url().includes('18081'))

  const st0 = await send({ type: 'state' })
  await send({ type: 'saveAccount', account: { provider: 'GENERIC', username: 'u', password: 'p', apiToken: '', apiLogin: '', apiPassword: '', apiToken2: '', proxies: [] } })
  await send({ type: 'selectProvider', provider: 'GENERIC' })
  await send({ type: 'updateSettings', patch: { connection: { ...st0.settings.connection, protocol: 'HTTP', gateways: { GENERIC: { host: 'gw.proxy.test', port: 18080 } } }, recheckOnConnect: true, bypassLan: true, killSwitch: true, autoConnect: false } })
  await send({ type: 'savePrefs', prefs: { useHelper: false } })
  const masked = await send({ type: 'state' })
  check(masked.accounts.GENERIC.password !== 'p' && masked.accounts.GENERIC.password !== '', 'state returns a placeholder, not the proxy password')

  await send({ type: 'connect' })
  const s1 = await waitFor((x) => x.phase === 'CONNECTED' && !x.checking && x.trafficBlocked && /Couldn't check/.test(x.message ?? ''), 'gate closed, check failed')
  check(seen.some((u) => u.includes('generate_204')), 'the extension\'s own probe passes the closed gate')
  check(seen.some((u) => u.startsWith('CONNECT api.ipify.org')), 'the extension\'s own IP check passes the closed gate')
  check(s1.incognitoDirect === true, 'status says incognito windows go direct (extension not allowed there)')

  const tryFetch = (page, u) => page.evaluate((url) => fetch(url).then((r) => r.text(), (e) => 'BLOCKED ' + e.message), u)
  for (const u of ['http://plain.evil.test/a', 'http://10.evil.test/b', 'http://localhost.evil.test/c', 'http://192.168.1.1.evil.test/d']) {
    const r = await tryFetch(ui, u)
    check(r.startsWith('BLOCKED'), `gate closed: page fetch ${u} is blocked`, r.slice(0, 40))
  }
  const t3 = await ctx.newPage()
  await t3.goto('http://127.0.0.1:18081/?nav').catch(() => undefined)
  check(t3.url() === 'http://127.0.0.1:18081/?nav', 'gate closed: a LAN page load still opens (LAN bypass)', t3.url())

  if (pageSw) {
    const r = await pageSw.evaluate(() => fetch('http://plain.evil.test/sw').then((r) => r.text(), (e) => 'BLOCKED ' + e.message))
    check(r.startsWith('BLOCKED'), 'gate closed: a site\'s service worker fetch is blocked', r.slice(0, 40))
  } else check(false, 'site service worker found')
  const before = seen.length
  const r4 = await site.evaluate(() => fetch('/data?x=' + Math.random()).then((r) => r.text(), (e) => 'BLOCKED ' + e.message))
  check(r4.startsWith('BLOCKED') && !seen.slice(before).some((u) => u.includes('/data')), 'gate closed: an open service-worker page can\'t fetch through the proxy', r4.slice(0, 40))

  const original = 'http://plain.evil.test/authorize?redirect_uri=https%3A%2F%2Fapp.example%2Fcb%3Fa%3D1%26b%3D2&q=100%'
  const t5 = await ctx.newPage()
  await t5.goto(original).catch(() => undefined)
  await sleep(500)
  check(/^chrome-extension:\/\/[^/]+\/blocked\.html#/.test(t5.url()), 'gate closed: a page load lands on blocked.html', t5.url().slice(0, 80))
  check((await t5.evaluate(() => document.getElementById('target')?.textContent)) === original, 'blocked.html keeps the continue URL byte for byte')
  // A web page can't fetch or open it (use_dynamic_url): no fingerprinting, no redirects through it.
  const probe = await t3.evaluate((u) => fetch(u).then(() => 'loaded', (e) => 'ERR ' + e.message), `chrome-extension://${id}/blocked.html`)
  check(probe.startsWith('ERR'), 'a web page can\'t fetch blocked.html (extension not detectable that way)', probe)
  await t3.evaluate((u) => { location.href = u }, `chrome-extension://${id}/blocked.html#https://evil.example/`).catch(() => undefined)
  await sleep(800)
  check(!t3.url().includes('blocked.html') || (await t3.title().catch(() => '')) === '', 'a web page can\'t navigate to blocked.html', t3.url())

  // Reload while connected with the gate open: it must come back connected, not cleared.
  await send({ type: 'disconnect' })
  await send({ type: 'updateSettings', patch: { recheckOnConnect: false } })
  await send({ type: 'connect' })
  await waitFor((x) => x.phase === 'CONNECTED' && !x.trafficBlocked, 'connected, gate open')
  // Reload the way the extensions page does (chrome.runtime.reload() leaves a --load-extension install disabled).
  const mgmt = await ctx.newPage()
  await mgmt.goto('chrome://extensions/')
  await mgmt.evaluate(() => chrome.developerPrivate.updateProfileConfiguration({ inDeveloperMode: true }))
  await sleep(1000)
  await mgmt.evaluate((x) => chrome.developerPrivate.reload(x, { failQuietly: true }), id)
  await sleep(5000)
  for (let i = 0; ; i++) { try { ui = await openUi(); break } catch (e) { if (i > 20) throw e; await sleep(1000) } }
  const after = await ui.evaluate(async () => ({
    proxy: (await chrome.proxy.settings.get({})).levelOfControl,
    phase: (await chrome.storage.session.get('runtime')).runtime?.status?.phase ?? '(none)',
  }))
  check(after.proxy === 'controlled_by_this_extension' && ['CONNECTING', 'CONNECTED'].includes(after.phase), 'extension reload while connected reconnects', after)
  const s7 = await waitFor((x) => x.phase === 'CONNECTED' && !x.trafficBlocked, 'connected again after reload')
  const before7 = seen.length
  const t7 = await ctx.newPage()
  await t7.goto('http://plain.evil.test/after-reload').catch(() => undefined)
  check(seen.slice(before7).some((u) => u.includes('after-reload')), 'after the reload tabs go through the proxy', s7.phase)
} catch (e) {
  console.error('ERROR', e)
  failures++
} finally {
  await ctx.close().catch(() => undefined)
  proxy.close(); lan.close()
  rmSync(profile, { recursive: true, force: true })
}
console.log(failures ? `${failures} FAILED` : 'all passed')
process.exit(failures ? 1 : 0)
