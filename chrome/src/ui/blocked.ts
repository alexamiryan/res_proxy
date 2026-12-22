// Shown instead of a page while the traffic gate is closed; goes to the page once the exit IP is clean.
import type { TunnelStatus } from '../shared/protocol'

// The gate's redirect puts the original URL after `#` exactly as it was requested: keep it byte for byte (decoding
// would re-split encoded query values, and a lone `%` would throw).
const target = location.hash.slice(1)
const safe = /^(https?|wss?):\/\//i.test(target) ? target : ''
let host = ''
try { host = safe ? new URL(safe).hostname : '' } catch { /* not a URL */ }
document.getElementById('target')!.textContent = safe
if (host) document.title = `${host} · waiting for a checked IP`

const blocked = (s: TunnelStatus) => !(s.phase === 'DISCONNECTED' || s.phase === 'ERROR' || (s.phase === 'CONNECTED' && !s.trafficBlocked))
/**
 * Goes on by itself only after this page has seen the gate closed: that is how the gate sends tabs here. Opened any
 * other way (a site linking to this page, a stale tab after a restart) it never redirects on its own; the user can
 * click the address instead.
 */
let sawBlocked = false
let done = false

function show(s: TunnelStatus | undefined) {
  if (!s || done) return
  if (blocked(s)) sawBlocked = true
  else if (safe) {
    if (sawBlocked) {
      done = true
      location.replace(safe)
      return
    }
    offerLink()
  }
  const t = document.getElementById('title')!
  const m = document.getElementById('msg')!
  if (!blocked(s)) t.textContent = 'Traffic is not blocked'
  else if (s.phase === 'PROXY_DOWN') t.textContent = `Proxy unreachable${s.trafficBlocked ? ' — traffic blocked' : ''}`
  else if (s.checking) t.textContent = s.rotationAttempt > 0 ? `Finding a clean IP… (rotation ${s.rotationAttempt})` : 'Checking the exit IP…'
  else t.textContent = 'Traffic blocked'
  if (s.message) m.textContent = s.message
}

function offerLink() {
  const el = document.getElementById('target')!
  if (el.querySelector('a')) return
  const a = document.createElement('a')
  a.href = safe
  a.rel = 'noreferrer'
  a.textContent = `Continue to ${host || safe}`
  el.textContent = ''
  el.appendChild(a)
}

async function poll() {
  try {
    const { runtime } = await chrome.storage.session.get('runtime')
    show((runtime as { status?: TunnelStatus } | undefined)?.status)
  } catch { /* not allowed */ }
}
chrome.storage.onChanged.addListener((c, area) => {
  if (area === 'session' && c.runtime?.newValue) show((c.runtime.newValue as { status: TunnelStatus }).status)
})
void poll()
setInterval(poll, 2000)
