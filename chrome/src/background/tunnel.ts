// The connection controller — Chrome counterpart of android/.../vpn/ProxyVpnService.kt.
//
//   tabs → Chrome proxy (PAC) → [native helper 127.0.0.1 → [WireGuard] →] residential proxy
//
// Invariants (same as Android, see AGENTS.md):
// - No leaks: the PAC points at the proxy (or a dead local port) before any upstream I/O, and stays set
//   across rotations, settings changes, repairs and outages. Only `disconnect` (or kill switch off) clears it.
// - Tabs only get internet through a checked IP: the gate (DNR session rules) is closed from connect, every
//   new session and upstream rebuild until the exit IP's verdict is below the rotate threshold.
// - Never fall back to an unchained connection when the selected VPN can't be set up.
// - Background failures never leave things half-done: errors are caught, logged and turn into PROXY_DOWN / retry.

import {
  type Account, type AppSettings, type Provider, type StaticProxy, type Verdict, PROVIDER_LABEL, PROXY_TYPE_LABEL, SEVERITY, accountProxies,
  accountReady, chromeChainProblem, clamp, ipLocked, locationLabel, parseVpnExit, proxyTypeOf, selectedProxy, sessionKey, staticLabel, withSession, randomId,
} from '../core/models'
import { type Endpoint, buildEndpoint, newSessionId, profileFrom } from '../core/presets'
import { isIpRoyalRotate, rotateRequestUrl } from '../core/providers'
import { buildPac, goesDirect } from '../core/pac'
import {
  type ReputationReport, type SourceResult, CHECK_HOSTS, DNSBL_ZONES, IP_ECHO, PROBE_URL, isDeadExitStatus, REPORT_CACHE_MS, aggregate,
  dnsblControlName, dnsblName, failed, interpretDnsbl, parseEcho, sourceRequests,
} from '../core/reputation'
import { isHostName, isIPv6 } from '../core/net'
import { MULLVAD_DNS, MullvadClient, parseWireGuard, pickRelay, relayLabel, wgQuick, type MullvadRelay } from '../core/vpn'
import { type TunnelStatus, idleStatus, isActive } from '../shared/protocol'
import { Helper, HelperError, type HelperStatus } from './helper'
import { type GateScope, applyPac, clearProxy, closeGate, incognitoAllowed, notify, openGate, protectWebRtc, proxyControlledByOther, setBadge } from './browser'
import { log } from './log'
import { FailureStreak, type HelperCounters, RequestQueue, helperDelta } from '../core/health'
import { type LocalPrefs, addUsage, loadPrefs, loadSecrets, loadSettings, updateSecrets, updateSettings, type Secrets } from './store'

const TICK_MS = 5000
/** After one failed periodic probe: confirm this soon instead of a whole interval later (stability review S10). */
const CONFIRM_MS = 8000
const CONFIRM_MESSAGE = "Proxy didn't answer a check — checking again…"
/** Rotations in a row without a pause; after that one every ROTATION_PAUSE_MS (under the worker's 30 s idle limit). */
const QUICK_ROTATIONS = 10
const ROTATION_PAUSE_MS = 20_000
/** Probes in a row where the proxy answered but couldn't reach the target: the sticky exit node is gone. */
const DEAD_EXIT_PROBES = 2
/** A mobile proxy's modem takes a while to reconnect after its change-IP link was called. */
const MOBILE_ROTATE_WAIT_MS = 15_000
/** PAC target while nothing is listening yet: every proxied request fails, nothing goes direct. */
const BLACKHOLE = 'PROXY 127.0.0.1:9'
/** A provider can swap the IP behind a sticky session: look at it this often while connected. */
const IP_WATCH_MS = 5 * 60_000
/** After an empty-session wake: how long onStartup / onInstalled may take before the worker decides by itself. */
const EVENT_WAIT_MS = 10_000
/** A helper that exits again within this time is restarted with a growing delay. */
const HELPER_STABLE_MS = 60_000
const HELPER_BACKOFF_MAX_MS = 60_000

class ProxyAuthError extends Error {}
/** The proxy works but couldn't reach the probe target: the sticky session's exit node is gone. */
class ExitNodeError extends Error {}

/** Survives service-worker restarts (chrome.storage.session lives as long as the browser session). */
interface Runtime {
  status: TunnelStatus
  via: 'direct' | 'helper' | null
  endpoint: Endpoint | null
  /** Direct mode: the proxy host as written in the PAC. Alternates with a trailing-dot spelling on every
   * credential change, so Chrome's proxy auth cache (keyed by host) can't keep sending the old session. */
  proxyHost: string
  helperPort: number
  helperToken: string
  cleanIp: string | null
  waitingForUser: boolean
  builtWith: Keys | null
  /** Chain and upstream keys of the last attempt, also a failed one: the health loop retries that, not every settings change. */
  tried: string
  /** Routing settings the current PAC was made from. */
  scope: GateScope | null
  provider: Provider | null
  /**
   * Set by the Restart button until the gate opens for a checked IP (or a disconnect): until then a failure keeps
   * traffic blocked even with the kill switch off.
   */
  restarting: boolean
  /** When the exit IP was last looked up. */
  ipCheckedAt: number
}

/** What runs right now, by part. `chain` = everything before the proxy, `check` = what decides whether an IP passes. */
interface Keys { routing: string; chain: string; upstream: string; check: string; webRtc?: boolean }

/**
 * Why resume() runs: the browser started, the extension was installed / updated / reloaded / switched on again, a plain
 * worker restart, or (`late`) an empty session for which none of those events came.
 */
export type ResumeTrigger = 'startup' | 'installed' | 'wake' | 'late'

const emptyRuntime = (): Runtime => ({
  status: idleStatus(), via: null, endpoint: null, proxyHost: '', helperPort: 0, helperToken: '',
  cleanIp: null, waitingForUser: false, builtWith: null, tried: '', scope: null, provider: null, restarting: false, ipCheckedAt: 0,
})

export class Tunnel {
  private rt: Runtime = emptyRuntime()
  private loaded: Promise<void>
  private queue: Promise<unknown> = Promise.resolve()
  private helper: Helper | null = null
  private checkToken = 0
  /** Bumped by every blockTraffic(): a check that started before a block (new session, rebuild) can't reopen the gate. */
  private gateGen = 0
  /** chrome.storage.session held a runtime when this worker started (false after a browser start or extension reload). */
  private hadRuntime = false
  private checkRunning = false
  private lastCheckKick = 0
  private healthTimer: ReturnType<typeof setInterval> | null = null
  private reports = new Map<string, ReputationReport>()
  private relays: MullvadRelay[] = []
  private chainDns: string | null = null
  private chainStartedAt = 0
  private chainBroken = false
  /** Direct mode: requests whose proxy auth we already answered once (a second challenge = rejected). */
  private authTries = new Map<string, number>()
  private authRejected = false
  // health
  private fails = 0
  /** Probes in a row that failed with a dead exit node. */
  private deadExitProbes = 0
  private lastProbe = 0
  private lastPing = 0
  private lastRepairAt = 0
  private failedRepairs = 0
  private seen: HelperCounters = { conns: 0, connFails: 0 }
  private streak = new FailureStreak()
  private lastCounters: { down: number; up: number } | null = null
  private unsavedUsage = { rx: 0, tx: 0 }
  private directRequests = new RequestQueue()
  /** This worker has connected already: a second start event has nothing left to do. */
  private connectedHere = false
  /** onStartup / onInstalled / the user decided what an empty session means. */
  private decided = false
  /** An event or the `late` fallback connected, not the user: a browser start that is reported after it can still undo it. */
  private byEvent = false
  /** The `late` fallback turned ResProxy off; an onInstalled that still comes turns it back on. */
  private lateOff = false
  /** startUpstream is running: it reports the helper's exit itself. */
  private building = false
  private helperExits = 0
  private helperRetry: ReturnType<typeof setTimeout> | null = null
  private watchingIp = false

  constructor() {
    this.loaded = this.restore()
  }

  // ---------- state ----------

  get status(): TunnelStatus { return this.rt.status }

  private async restore() {
    const { runtime, relays } = await chrome.storage.session.get(['runtime', 'relays'])
    if (runtime) this.rt = { ...emptyRuntime(), ...(runtime as Runtime) }
    this.hadRuntime = !!runtime
    if (Array.isArray(relays)) this.relays = relays as MullvadRelay[]
  }

  private persist() {
    void chrome.storage.session.set({ runtime: this.rt }).catch(() => undefined)
  }

  private update(fn: (s: TunnelStatus) => TunnelStatus) {
    let s = fn(this.rt.status)
    // Whatever finishes meanwhile (a probe, a rebuild): never "connected" while tabs go through someone else's proxy.
    if (this.proxyTakenOver && isActive(s.phase)) {
      s = { ...s, phase: 'PROXY_DOWN', checking: false, exitIp: undefined, report: undefined, message: takenOverMessage(s.trafficBlocked) }
    }
    this.rt.status = s
    this.persist()
    void setBadge(
      s.phase === 'CONNECTED' && !s.trafficBlocked ? 'ok'
        : s.phase === 'ERROR' ? 'error'
          : s.phase === 'DISCONNECTED' ? 'off'
            : s.phase === 'PROXY_DOWN' || s.trafficBlocked ? (s.checking ? 'busy' : 'blocked') : 'busy',
    ).catch(() => undefined)
  }

  /** Runs [fn] after every earlier locked operation (the Android service's Mutex). */
  private locked<T>(fn: () => Promise<T>): Promise<T> {
    const run = this.queue.then(fn)
    this.queue = run.catch(() => undefined)
    return run
  }

  /** Background jobs never throw out: log, and reconnect if the job was part of a live connection. */
  private guard(what: string, p: Promise<unknown>) {
    p.catch(async (e) => {
      log.error(`${what} failed, reconnecting`, e)
      await new Promise((r) => setTimeout(r, 3000))
      if ((await loadSettings()).wasConnected && isActive(this.rt.status.phase)) this.guard('reconnect', this.connect(false))
    })
  }

  // ---------- lifecycle ----------

  /**
   * Service worker (re)started; see [ResumeTrigger] and main.ts.
   *
   * A direct connection carries on; a helper connection died with the worker, so it reconnects, and so does one that
   * was interrupted halfway. A browser start, an extension reload or switching the extension off and on clears
   * chrome.storage.session: then `wasConnected` says whether the user had ResProxy on. After a reload / update it
   * reconnects (on stays on); after a browser start only with auto-connect. Decision, cleanup and reconnect run under
   * the lock and do nothing once this worker has connected, so events may come late or twice.
   */
  async resume(trigger: ResumeTrigger): Promise<void> {
    await this.loaded
    if (trigger === 'wake' && !this.hadRuntime) {
      // The event that emptied the session decides. None comes when the extension was switched off and on again.
      setTimeout(() => { if (!this.decided) void this.resume('late') }, EVENT_WAIT_MS)
      return
    }
    if (trigger !== 'wake') this.decided = true
    const done = this.locked(async () => {
      const s = await loadSettings()
      if (isActive(this.rt.status.phase)) {
        if (this.connectedHere) {
          // An update applied at the browser's start reports itself first: without auto-connect a start doesn't connect.
          if (trigger !== 'startup' || !this.byEvent || s.autoConnect) return
          await updateSettings((x) => ({ ...x, wasConnected: false }))
          await this.teardown()
          this.update(() => idleStatus())
          return
        }
        const settled = this.rt.status.phase === 'CONNECTED' || this.rt.status.phase === 'PROXY_DOWN'
        if (trigger === 'wake' && this.rt.via === 'direct' && this.rt.endpoint && settled) {
          this.update((x) => ({ ...x, checking: false }))
          this.startHealth()
          return
        }
        return this.connectLocked(false)
      }
      const auto = trigger === 'startup' || trigger === 'late'
      if (trigger === 'installed' ? s.wasConnected || this.lateOff : auto && s.wasConnected && s.autoConnect) {
        this.byEvent = true
        return this.connectLocked(false)
      }
      // Not connected: make sure nothing of ours is left in Chrome's settings (they persist across restarts).
      if (auto && s.wasConnected) {
        this.lateOff = trigger === 'late'
        await updateSettings((x) => ({ ...x, wasConnected: false }))
      }
      await clearProxy().catch(() => undefined)
      await openGate().catch(() => undefined)
      await protectWebRtc(false)
      this.update((x) => x)
    })
    this.guard('resume', done)
    await done.catch(() => undefined)
  }

  /**
   * [user] = the user turned ResProxy on (popup). Then a setup problem (no account, a chain Chrome can't build, the
   * helper missing) turns it back off with the reason. Otherwise (resume, repair, reconnect) the connection was
   * already on: with the kill switch it stays up, traffic blocked, and keeps retrying (Android's `proxyJustTurnedOn`).
   */
  connect(user = false): Promise<void> {
    return this.locked(() => {
      if (user) this.byEvent = false
      return this.connectLocked(user)
    })
  }

  /**
   * The popup's Restart: rebuilds the whole connection (helper process included) like a reconnect, without ever
   * opening the gate or clearing the PAC on the way: the gate closes first, Chrome points at the dead proxy, and
   * only the new IP check opens the gate again. A failure leaves traffic blocked and retrying, whatever the kill
   * switch says; it never disconnects.
   */
  restart(): Promise<void> {
    return this.locked(async () => {
      await this.loaded
      if (!isActive(this.rt.status.phase)) return
      log.info('restart: user')
      this.rt.restarting = true
      this.persist()
      this.cancelCheck()
      try {
        await this.blockTraffic()
        await this.setPac(await loadSettings(), BLACKHOLE)
        await this.stopUpstream()
        const h = this.helper
        this.helper = null // its onDisconnect then does nothing
        h?.disconnect()
        await this.connectLocked(false)
      } catch (e) {
        await this.onProxyFailure(e) // the health loop retries
      }
    })
  }

  private async connectLocked(user: boolean): Promise<void> {
    await this.loaded
    this.connectedHere = true
    this.decided = true
    this.lateOff = false
    this.cancelCheck()
    // Block tabs and point Chrome at a dead proxy first: nothing goes out directly from here on.
    this.gateGen++
    let s = await loadSettings()
    await closeGate(gateScope(s))
    if (await proxyControlledByOther()) return this.setupProblem(s, 'Another extension controls Chrome\'s proxy settings. Turn it off, then connect again.', user)
    this.proxyTakenOver = false
    await applyPac(pac(s, BLACKHOLE))
    const prefs = await loadPrefs()
    await protectWebRtc(prefs.webRtcProtection)
    await this.stopUpstream()
    this.resetHealth()

    let secrets: Secrets
    try {
      secrets = await loadSecrets()
      checkConfig(s, secrets)
    } catch (e) {
      return this.setupProblem(s, (e as Error).message, user)
    }
    const account = secrets.accounts[s.provider]
    const type = proxyTypeOf(s)
    if (type === 'RESIDENTIAL' && s.connection.sticky) s = await updateSettings((x) => withSession(x, x.sessionId || newSessionId()))
    s = await updateSettings((x) => ({ ...x, wasConnected: true }))
    this.rt = {
      ...emptyRuntime(),
      provider: s.provider,
      // Nothing runs yet: startUpstream fills in the rest.
      builtWith: { ...NOTHING_BUILT, routing: routingKey(s), check: checkKey(s), webRtc: prefs.webRtcProtection },
      scope: gateScope(s),
      restarting: this.rt.restarting,
      status: {
        ...idleStatus(), phase: 'CONNECTING', trafficBlocked: true, sessionId: type === 'RESIDENTIAL' ? s.sessionId : undefined,
        profileName: profileName(s, account), incognitoDirect: !(await incognitoAllowed()) || undefined,
      },
    }
    this.update((x) => x)
    this.startHealth()
    try {
      await this.startUpstream(s, secrets)
    } catch (e) {
      if (e instanceof ConfigError && user) { await this.teardown(); return this.fail(e.message, true) }
      log.warn('start failed', e)
      if (!(await this.onProxyFailure(e))) return
    }
    this.update((x) => (x.phase === 'PROXY_DOWN' ? x : { ...x, phase: 'CONNECTED', connectedAt: Date.now(), message: undefined }))
    log.info(`connected via ${this.rt.via ?? 'nothing yet'} (${this.rt.status.phase})`)
    this.launchCheck(false)
  }

  /**
   * Nothing can be built (no account, unreadable accounts, unsupported chain). Turned on by the user: off again with
   * the reason. Already on: with the kill switch, PROXY_DOWN with the dead PAC and the gate closed while the health
   * loop retries; without it, off (traffic direct, as the kill switch says).
   */
  private async setupProblem(s: AppSettings, message: string, user: boolean) {
    if (user || (!s.killSwitch && !this.rt.restarting)) return this.fail(user ? message : `${message} — disconnected (kill switch is off)`, user)
    log.warn('setup problem, retrying:', message)
    // builtWith that matches nothing: the next settings or account change rebuilds at once.
    this.rt = {
      ...emptyRuntime(), provider: s.provider, builtWith: { ...NOTHING_BUILT }, restarting: this.rt.restarting,
      status: { ...idleStatus(), phase: 'PROXY_DOWN', trafficBlocked: true, message: `${message} — traffic blocked, retrying` },
    }
    this.update((x) => x)
    this.startHealth()
  }

  disconnect(): Promise<void> {
    return this.locked(async () => {
      this.decided = true
      await updateSettings((x) => ({ ...x, wasConnected: false }))
      await this.teardown()
      this.update(() => idleStatus())
    })
  }

  private async teardown() {
    this.connectedHere = false
    this.byEvent = false
    this.cancelCheck()
    this.stopHealth()
    if (this.helperRetry) clearTimeout(this.helperRetry)
    this.helperRetry = null
    await this.flushUsage()
    await this.stopUpstream()
    this.helper?.disconnect()
    this.helper = null
    await clearProxy().catch(() => undefined)
    await openGate().catch(() => undefined)
    await protectWebRtc(false)
    this.rt = { ...emptyRuntime(), status: this.rt.status }
    this.chainBroken = false
    this.chainDns = null
    this.helperExits = 0
    this.proxyTakenOver = false
    this.persist()
  }

  /** Disconnects with [message]. [userOff]: the user's own connect failed, so ResProxy is off again (not retried). */
  private async fail(message: string, userOff = false) {
    if (userOff) await updateSettings((x) => ({ ...x, wasConnected: false }))
    await this.teardown()
    this.update(() => ({ ...idleStatus(), phase: 'ERROR', message }))
  }

  // ---------- upstream ----------

  /** Points Chrome at [directive] with the routing settings of [s], and remembers that those apply. */
  private async setPac(s: AppSettings, directive: string) {
    await applyPac(pac(s, directive))
    this.rt.scope = gateScope(s)
    if (this.rt.builtWith) this.rt.builtWith.routing = routingKey(s)
  }

  /** A sticky residential connection without a remembered session gets a new one. */
  private async withSessionId(s: AppSettings): Promise<AppSettings> {
    if (proxyTypeOf(s) !== 'RESIDENTIAL' || !s.connection.sticky || s.sessionId) return s
    return updateSettings((x) => withSession(x, x.sessionId || newSessionId()))
  }

  /** Replaces the whole upstream, VPN included; Chrome points at the dead proxy meanwhile, never at the old path. */
  private async rebuild(s: AppSettings, secrets: Secrets) {
    this.chainBroken = false
    const prev = this.rt.proxyHost
    await this.stopUpstream()
    await this.setPac(s, BLACKHOLE)
    await this.startUpstream(s, secrets, prev)
  }

  /** Starts the path to the proxy for the current settings and points Chrome at it. A failed start leaves nothing (`via` null). */
  private async startUpstream(s: AppSettings, secrets: Secrets, prevProxyHost = '') {
    const prefs = await loadPrefs()
    const chain = chainKey(s, secrets, prefs), upstream = upstreamKey(s, secrets)
    this.rt.tried = chain + upstream
    this.building = true
    try {
      await this.buildUpstream(s, secrets, prefs, prevProxyHost)
    } catch (e) {
      this.rt.via = null
      this.rt.endpoint = null
      throw e
    } finally {
      this.building = false
    }
    if (this.rt.builtWith) Object.assign(this.rt.builtWith, { chain, upstream })
    this.persist()
  }

  private async buildUpstream(s: AppSettings, secrets: Secrets, prefs: LocalPrefs, prevProxyHost: string) {
    checkConfig(s, secrets)
    const account = secrets.accounts[s.provider]!
    let profile = profileFrom(account, s)
    const st = profile.static
    const type = proxyTypeOf(s)
    if (type !== 'RESIDENTIAL' && !st) throw new ConfigError(`No ${PROXY_TYPE_LABEL[type]} proxy for ${PROVIDER_LABEL[s.provider]} (Settings → Providers)`)
    if (!st && !profile.host.trim() && s.provider === 'GENERIC') throw new ConfigError('Proxy host is empty (Settings → Providers → Custom)')
    // The helper first: with an empty cache the VPN's server list is fetched through it (Chrome points at a dead proxy).
    const helperOk = prefs.useHelper && (await this.ensureHelper())
    const vpn = s.chainEnabled ? await this.resolveVpn(s, secrets) : null
    const socksLogin = st ? !st.httpPort && st.socksPort > 0 && !!st.username.trim()
      : profile.protocol === 'SOCKS5' && !!profile.username.trim() && s.provider === 'GENERIC'
    const needsHelper = !!vpn || socksLogin
    if (needsHelper && !helperOk) {
      const why = vpn ? 'VPN chaining' : st ? 'This proxy only offers SOCKS5 with a password, which' : 'SOCKS5 with a password'
      // Never fall back to an unchained connection: that would show the real IP to the proxy.
      if (vpn) this.chainBroken = true
      throw new ConfigError(`${why} needs the ResProxy helper app. Install it from Settings → Helper, then connect again.`)
    }
    if (!helperOk && st) {
      // Chrome can't send a password to a SOCKS5 proxy: use the proxy's HTTP port when it has one.
      if (st.httpPort > 0) profile = { ...profile, protocol: 'HTTP' }
    } else if (!helperOk && profile.protocol === 'SOCKS5' && s.provider !== 'GENERIC') {
      // Chrome can't send a password to a SOCKS5 proxy; the providers' HTTP gateways take the same credentials.
      profile = { ...profile, protocol: 'HTTP', port: 0 }
    }
    const ep = buildEndpoint(profile)
    checkEndpoint(ep, s, !!st)
    this.rt.endpoint = ep
    this.authRejected = false
    this.authTries.clear()
    if (!vpn) this.chainDns = null
    this.update((x) => ({ ...x, chainName: vpn?.name, vpnPingMs: undefined }))

    if (helperOk) {
      this.rt.via = 'helper'
      this.rt.helperToken ||= randomId(24)
      this.chainStartedAt = Date.now()
      const port = await this.helper!.start(ep, vpn?.config ?? null, this.rt.helperToken)
      this.rt.helperPort = port
      // The helper's counters start at zero with each start.
      this.lastCounters = { down: 0, up: 0 }
      this.seen = { conns: 0, connFails: 0, answered: 0, unanswered: 0 }
      await this.setPac(s, `PROXY 127.0.0.1:${port}`)
    } else {
      this.rt.via = 'direct'
      // Chrome caches proxy credentials per proxy host and would keep sending the old session's: clear them whenever
      // the credentials differ from the last ones used for this host, also across disconnects and worker restarts.
      if (prevProxyHost) await clearProxyAuthCache(prevProxyHost)
      const authKey = `${ep.host.toLowerCase()}|${hash(`${ep.username}\n${ep.password}`)}`
      const { proxyAuthKey } = await chrome.storage.local.get('proxyAuthKey')
      if (proxyAuthKey !== authKey) {
        if (!prevProxyHost || prevProxyHost !== ep.host) await clearProxyAuthCache(ep.host)
        await chrome.storage.local.set({ proxyAuthKey: authKey })
      }
      this.rt.proxyHost = ep.host
      await this.setPac(s, pacDirective(ep, this.rt.proxyHost))
    }
    this.update((x) => ({ ...x, via: this.rt.via ?? undefined }))
  }

  /** Switches the running upstream to new credentials (new session / location) on the same chain, without opening a gap. */
  private async swapUpstream(s: AppSettings, secrets: Secrets) {
    const account = secrets.accounts[s.provider]
    if (!account) throw new ConfigError(`Add your ${PROVIDER_LABEL[s.provider]} account first`)
    if (this.rt.via !== 'helper' || !this.helper?.connected) {
      const prev = this.rt.proxyHost
      await this.stopUpstream()
      await this.startUpstream(s, secrets, prev)
      return
    }
    checkConfig(s, secrets)
    const profile = profileFrom(account, s)
    const ep = buildEndpoint(profile)
    checkEndpoint(ep, s, !!profile.static)
    const upstream = upstreamKey(s, secrets)
    this.rt.tried = (this.rt.builtWith?.chain ?? '') + upstream
    this.rt.endpoint = ep
    try {
      await this.helper.setUpstream(ep)
    } catch (e) {
      // Still on the old credentials: count it as not running, so the health loop rebuilds with the new ones.
      this.rt.via = null
      this.rt.endpoint = null
      throw e
    }
    if (this.rt.builtWith) this.rt.builtWith.upstream = upstream
    this.persist()
  }

  private async stopUpstream() {
    if (this.helper?.connected) await this.helper.stop()
    this.rt.endpoint = null
    this.rt.via = null
    if (this.rt.builtWith) Object.assign(this.rt.builtWith, { chain: '', upstream: '' })
    this.persist() // a worker that dies from here on must rebuild, not carry on
  }

  private async ensureHelper(): Promise<boolean> {
    if (this.helper?.connected) return true
    const h = new Helper()
    try {
      await h.hello()
    } catch {
      h.disconnect()
      return false
    }
    const startedAt = Date.now()
    h.onDisconnect = (reason) => {
      if (this.helper !== h) return
      this.helper = null
      this.helperExits = Date.now() - startedAt < HELPER_STABLE_MS ? this.helperExits + 1 : 1
      // During a start the start itself fails, and the health loop retries it.
      if (!this.building && this.helperGone()) this.restartHelper(reason)
    }
    this.helper = h
    return true
  }

  /** The connection needs the helper, and it isn't there. */
  private helperGone() { return isActive(this.rt.status.phase) && this.rt.via === 'helper' && !this.helper?.connected }

  /** The local proxy is gone: Chrome's requests fail (blocked), never direct. Bring it back; later and later if it keeps exiting. */
  private restartHelper(reason: string) {
    const wait = this.helperExits < 2 ? 0 : Math.min(2000 * 2 ** (this.helperExits - 2), HELPER_BACKOFF_MAX_MS)
    log.warn(`helper exited: ${reason}${wait ? `; starting it again in ${wait / 1000} s` : ''}`)
    if (this.helperRetry) clearTimeout(this.helperRetry)
    this.helperRetry = setTimeout(() => {
      this.helperRetry = null
      this.guard('helper restart', this.repair('helper exited', true, () => this.helperGone()))
    }, wait)
  }

  /** The VPN to chain through: display name, wg-quick text and its DNS server (for in-tunnel ping). */
  private async resolveVpn(s: AppSettings, secrets: Secrets): Promise<{ name: string; config: string }> {
    const e = parseVpnExit(s.vpnExit)
    try {
      if (!e) throw new Error('Choose a VPN server in the popup')
      if (e.kind === 'wg') {
        const p = secrets.vpnProfiles.find((x) => x.id === e.id)
        if (!p) throw new Error('The selected VPN profile was removed')
        const cfg = parseWireGuard(p.config)
        this.chainDns = cfg.dns.find((d) => !d.includes(':')) ?? cfg.dns[0] ?? null
        return { name: p.name || 'WireGuard', config: p.config }
      }
      let acc = secrets.mullvad
      if (!acc) throw new Error('Add your Mullvad account number in Settings → VPN')
      if (!acc.device) {
        if (acc.signedOut) throw new Error('Signed out of Mullvad in this browser. Log in again in Settings → VPN.')
        acc = await this.mullvadLogin()
      }
      const relays = await this.mullvadRelays(false).catch((err) => { if (this.relays.length) return this.relays; throw err })
      const relay = pickRelay(e.code, relays)
      if (!relay) throw new Error(`No Mullvad server matches “${e.code}”`)
      this.chainDns = MULLVAD_DNS
      return { name: `Mullvad ${relay.city} · ${relay.hostname}`, config: wgQuick(acc.device!, relay) }
    } catch (err) {
      this.chainBroken = true
      this.update((x) => ({ ...x, chainName: undefined }))
      throw new Error(`VPN: ${(err as Error).message}`)
    }
  }

  // ---------- Mullvad (also used by the settings UI) ----------

  /**
   * API calls go direct through the helper when it runs (like Android, outside the tunnel); otherwise plain fetch.
   * The helper answers at most 256 KB unless asked for more (`tooLarge` beyond).
   */
  apiFetch = async (url: string, init: RequestInit = {}): Promise<Response> => {
    const big = BIG_ANSWERS.some((u) => url.startsWith(u))
    if (this.helper?.connected) {
      try {
        const r = await this.helper.call('fetch', {
          url, method: init.method ?? 'GET', headers: init.headers ?? {}, body: typeof init.body === 'string' ? init.body : undefined,
          ...(big ? { max: BIG_MAX } : {}),
        }, 30_000)
        return textResponse(Number(r.status), String(r.body ?? ''))
      } catch (e) {
        if (!(e instanceof HelperError) || (e.code !== 'net' && e.code !== 'tooLarge')) throw e
        // Network error on the direct path (e.g. a filtering DNS) or an answer too big for native messaging: fall
        // through to Chrome, i.e. via the proxy.
      }
    }
    return fetchWithin(url, big ? 60_000 : 30_000, { method: init.method, headers: init.headers, body: init.body },
      async (r) => textResponse(r.status, await r.text()))
  }

  private get mullvad() { return new MullvadClient(this.apiFetch) }

  async mullvadLogin() {
    const cur = (await loadSecrets()).mullvad
    if (!cur) throw new Error('Add your Mullvad account number in Settings → VPN')
    const acc = await this.mullvad.login(cur.number, cur.device)
    await updateSecrets((x) => ({ ...x, mullvad: acc }))
    return acc
  }

  async mullvadRelays(force: boolean): Promise<MullvadRelay[]> {
    const { mullvadRelays } = await chrome.storage.local.get('mullvadRelays')
    const cached = mullvadRelays as { fetchedAt: number; relays: MullvadRelay[] } | undefined
    if (!force && cached && Date.now() - cached.fetchedAt < 6 * 3600_000 && cached.relays.length) {
      this.relays = cached.relays
      return cached.relays
    }
    try {
      const relays = await this.mullvad.relays()
      this.relays = relays
      await chrome.storage.local.set({ mullvadRelays: { fetchedAt: Date.now(), relays } })
      void chrome.storage.session.set({ relays })
      return relays
    } catch (e) {
      if (cached?.relays.length) { this.relays = cached.relays; return cached.relays }
      throw e
    }
  }

  /**
   * Checks this install's device still exists on the account; if it was removed (mullvad.net / another install)
   * marks this install signed out. false = removed, null = nothing to check or no answer.
   */
  async verifyMullvadDevice(): Promise<boolean | null> {
    const m = (await loadSecrets()).mullvad
    if (!m?.device) return null
    const ok = await this.mullvad.isDeviceRegistered(m.number, m.device.id).catch(() => null)
    if (ok === false) {
      log.warn('Mullvad device was removed from the account; signed out here')
      await updateSecrets((x) => ({ ...x, mullvad: x.mullvad ? { ...x.mullvad, device: null, signedOut: true } : null }))
    }
    return ok
  }

  /** Signs out in this install only: forgets the device key; the device stays on the account for anyone sharing it. */
  async signOutMullvadHere() {
    await updateSecrets((x) => ({ ...x, mullvad: x.mullvad ? { ...x.mullvad, device: null, signedOut: true } : null }))
  }

  /** Devices on the account; [number] defaults to the saved account. */
  async mullvadDevices(number?: string) {
    const n = number || (await loadSecrets()).mullvad?.number
    if (!n) throw new Error('Add your Mullvad account number first')
    return this.mullvad.devices(n)
  }

  async removeMullvadDevice(id: string, number?: string) {
    const n = number || (await loadSecrets()).mullvad?.number
    if (!n) throw new Error('Add your Mullvad account number first')
    await this.mullvad.removeDevice(n, id)
  }

  async removeMullvad() {
    const m = (await loadSecrets()).mullvad
    if (m?.device?.id) await this.mullvad.removeDevice(m.number, m.device.id).catch((e) => log.warn('remove device', e))
    await updateSecrets((x) => ({ ...x, mullvad: null }))
  }

  relayLabel(code: string) { return relayLabel(code, this.relays) }

  /** ICMP latency to every Mullvad relay / imported profile endpoint (needs the helper). */
  async latency(): Promise<Record<string, number | null>> {
    const secrets = await loadSecrets()
    const relays = secrets.mullvad ? await this.mullvadRelays(false).catch(() => this.relays) : []
    const targets: Record<string, string> = {}
    for (const r of relays) targets[`mullvad:${r.hostname}`] = r.ipv4
    for (const p of secrets.vpnProfiles) {
      try { targets[`wg:${p.id}`] = parseWireGuard(p.config).peers[0].endpointHost } catch { /* skip invalid */ }
    }
    const ad = this.helper?.connected ? this.helper : new Helper()
    try {
      const res = await ad.ping([...new Set(Object.values(targets))])
      return Object.fromEntries(Object.entries(targets).map(([k, ip]) => [k, res[ip] ?? null]))
    } finally {
      if (ad !== this.helper) ad.disconnect()
    }
  }

  // ---------- proxy auth (direct mode and helper token) ----------

  /** onAuthRequired handler: answers challenges from our proxy only. */
  async authFor(details: chrome.webRequest.OnAuthRequiredDetails): Promise<chrome.webRequest.BlockingResponse> {
    await this.loaded
    if (!details.isProxy || !isActive(this.rt.status.phase)) return {}
    const host = details.challenger.host.toLowerCase().replace(/\.$/, '')
    const tries = (this.authTries.get(details.requestId) ?? 0) + 1
    this.authTries.set(details.requestId, tries)
    if (this.authTries.size > 500) this.authTries.clear()
    if (this.rt.via === 'helper' && (host === '127.0.0.1' || host === 'localhost') && details.challenger.port === this.rt.helperPort) {
      return tries > 2 ? { cancel: true } : { authCredentials: { username: 'resproxy', password: this.rt.helperToken } }
    }
    const ep = this.rt.endpoint
    if (this.rt.via === 'direct' && ep && host === ep.host.toLowerCase().replace(/\.$/, '')) {
      if (tries > 1) {
        // Same request challenged again: the proxy rejected these credentials.
        this.authRejected = true
        return { cancel: true }
      }
      return { authCredentials: { username: ep.username, password: ep.password } }
    }
    return {}
  }

  /** Direct mode: what tabs' requests through the proxy did, for the health loop (LAN and excluded sites say nothing about it). */
  noteRequest(ok: boolean, host: string) {
    if (this.proxied(host)) this.directRequests.note(ok, host)
  }

  private proxied(host: string) {
    return this.rt.via === 'direct' && !(this.rt.scope && goesDirect(host, { ...this.rt.scope, checkHosts: CHECK_HOSTS }))
  }

  noteBytes(n: number, host: string) {
    if (n > 0 && this.proxied(host)) {
      this.unsavedUsage.rx += n
      this.rt.status.sessionDown += n
    }
  }

  // ---------- user actions ----------

  /**
   * New IP. Residential: a new sticky session. ISP: the account's next ISP proxy (wraps). Mobile: the proxy's
   * change-IP link, then a fresh check; without a link, like ISP. Asking twice for locked types is the UI's job.
   */
  async rotate(): Promise<void> {
    if (!isActive(this.rt.status.phase)) return
    const s = await loadSettings()
    const type = proxyTypeOf(s)
    if (type === 'RESIDENTIAL') {
      await this.switchSession((x) => withSession(x, newSessionId()))
      this.launchCheck(true)
      return
    }
    const account = (await loadSecrets()).accounts[s.provider]
    const cur = selectedProxy(s, account)
    if (type === 'MOBILE' && cur?.rotateUrl.trim()) {
      this.cancelCheck() // it would see the old IP
      await this.changeMobileIp(cur)
      this.launchCheck(true)
      return
    }
    const list = accountProxies(account, type)
    if (list.length < 2) throw new Error(`There is only one ${PROXY_TYPE_LABEL[type]} proxy${type === 'MOBILE' ? ' and it has no change-IP link' : ''}. Add more in Settings → Providers.`)
    const next = list[(list.findIndex((p) => p.id === cur?.id) + 1) % list.length]
    await this.switchSession((x) => ({ ...x, proxyId: next.id }))
    this.launchCheck(true)
  }

  /** Provider / location / selected proxy changed: reuse that place's remembered session (same IP) if it's still alive. */
  async applyLocation() {
    if (!isActive(this.rt.status.phase)) return
    const s = await loadSettings()
    await this.switchSession(proxyTypeOf(s) === 'RESIDENTIAL' ? (x) => withSession(x, x.sessionId || newSessionId()) : (x) => x)
    this.launchCheck(false)
  }

  recheck() {
    if (isActive(this.rt.status.phase)) this.launchCheck(true)
  }

  /**
   * Mobile proxy: calls its change-IP link (mobileproxy.space with format=json) and waits for the modem. Without the
   * helper the request goes through the very proxy being reset, so a failed request isn't final: the check decides.
   * The link carries the proxy's key: never logged.
   */
  private async changeMobileIp(st: StaticProxy) {
    await this.blockTraffic()
    this.update((x) => ({ ...x, phase: 'ROTATING', exitIp: undefined, report: undefined, message: 'Changing the mobile IP…' }))
    // No probes while the modem reconnects.
    this.lastProbe = Date.now() + MOBILE_ROTATE_WAIT_MS
    try {
      const url = rotateRequestUrl(st.rotateUrl)
      const headers: Record<string, string> = { Accept: 'application/json' }
      let method = 'GET'
      if (isIpRoyalRotate(url) && (await loadSettings()).provider === 'IPROYAL') {
        const token = (await loadSecrets()).accounts.IPROYAL?.apiToken2.trim() ?? ''
        if (!token) throw new Error("IPRoyal's rotation API needs the main API token (Providers → IPRoyal)")
        headers['X-Access-Token'] = token
        method = 'POST'
      }
      const r = await withTimeout(this.apiFetch(url, { method, headers }), 30_000)
      const body = await r.text()
      let err = r.ok ? '' : `HTTP ${r.status}`
      try {
        const j = JSON.parse(body) as { status?: string; message?: string }
        if (j?.status === 'err') err = j.message || 'error'
      } catch { /* not JSON */ }
      if (err) log.warn(`change-IP link of ${staticLabel(st)} answered: ${err}`)
      else log.info(`changed the IP of ${staticLabel(st)}`)
    } catch (e) {
      log.warn(`change-IP request for ${staticLabel(st)} failed (${(e as Error).message}); checking anyway`)
    }
    await new Promise((r) => setTimeout(r, MOBILE_ROTATE_WAIT_MS))
    this.lastProbe = Date.now()
    if (isActive(this.rt.status.phase)) this.update((x) => (x.phase === 'ROTATING' ? { ...x, phase: 'CONNECTED', message: undefined } : x))
  }

  /**
   * Applies [change] to the settings and switches the running upstream to the result without opening a gap. [alive]:
   * the check that asks for it; without one (user, dead exit) a running check ends first.
   */
  private switchSession(change: (s: AppSettings) => AppSettings, alive?: () => boolean): Promise<void> {
    return this.locked(async () => {
      if (!this.rt.endpoint && this.rt.status.phase !== 'PROXY_DOWN') return
      if (alive ? !alive() : !isActive(this.rt.status.phase)) return
      if (!alive) this.cancelCheck()
      await this.blockTraffic()
      const s = await updateSettings(change)
      const secrets = await loadSecrets()
      const chain = chainKey(s, secrets, await loadPrefs())
      this.rt.provider = s.provider
      this.update((x) => ({
        ...x, phase: 'ROTATING', sessionId: proxyTypeOf(s) === 'RESIDENTIAL' ? s.sessionId : undefined, exitIp: undefined, report: undefined,
        profileName: profileName(s, secrets.accounts[s.provider]),
      }))
      try {
        // Another chain by now (VPN switched on a moment ago): swapping only the proxy would leave the VPN out.
        if (this.chainBroken || !this.rt.via || chain !== this.rt.builtWith?.chain) await this.rebuild(s, secrets)
        else await this.swapUpstream(s, secrets)
        this.update((x) => ({ ...x, phase: 'CONNECTED', message: undefined }))
      } catch (e) {
        await this.onProxyFailure(e)
      }
    })
  }

  /** Settings or accounts changed while connected: apply what differs from what runs. Compared under the lock. */
  async settingsChanged() {
    await this.loaded
    let check = false
    await this.locked(async () => {
      const built = this.rt.builtWith
      if (!isActive(this.rt.status.phase) || !built) return
      let s = await loadSettings()
      const secrets = await loadSecrets().catch(() => null)
      if (!secrets) return // unreadable for now: the health loop's repairs report it
      const prefs = await loadPrefs()
      if (prefs.webRtcProtection !== built.webRtc) {
        built.webRtc = prefs.webRtcProtection
        await protectWebRtc(prefs.webRtcProtection)
      }
      const chain = chainKey(s, secrets, prefs), upstream = upstreamKey(s, secrets)
      if ((chain !== built.chain || upstream !== built.upstream) && chain + upstream !== this.rt.tried) {
        log.info('connection settings changed, rebuilding upstream')
        this.cancelCheck()
        await this.blockTraffic()
        this.update((x) => ({ ...x, phase: 'CONNECTING', exitIp: undefined, report: undefined, message: 'Applying new settings…' }))
        try {
          s = await this.withSessionId(s)
          this.rt.provider = s.provider
          this.update((x) => ({
            ...x, profileName: profileName(s, secrets.accounts[s.provider]), sessionId: proxyTypeOf(s) === 'RESIDENTIAL' ? s.sessionId : undefined,
          }))
          await this.rebuild(s, secrets)
          this.update((x) => ({ ...x, phase: 'CONNECTED', message: undefined }))
        } catch (e) {
          if (!(await this.onProxyFailure(e))) return
        }
        check = true
        return
      }
      if (routingKey(s) !== built.routing) {
        log.info('routing settings changed')
        await this.setPac(s, this.rt.via === 'helper' ? `PROXY 127.0.0.1:${this.rt.helperPort}` : this.rt.endpoint ? pacDirective(this.rt.endpoint, this.rt.proxyHost) : BLACKHOLE)
        if (this.rt.status.trafficBlocked) await closeGate(gateScope(s))
      }
      // What decides whether an IP passes changed: the current IP's verdict decides again.
      if (checkKey(s) !== built.check) {
        built.check = checkKey(s)
        check = true
      }
      this.persist()
    })
    if (check) this.launchCheck(false)
  }

  /** New or removed API keys change which sources a report has: re-check right away. */
  apiKeysChanged() {
    this.reports.clear()
    const st = this.rt.status
    if (st.phase === 'CONNECTED' && !st.checking) this.launchCheck(true)
  }

  // ---------- traffic gate ----------

  private async blockTraffic() {
    this.gateGen++
    const s = await loadSettings()
    await closeGate(gateScope(s))
    this.rt.cleanIp = null
    this.rt.waitingForUser = false
    if (this.helper?.connected) await this.helper.closeConnections().catch(() => undefined)
    this.update((x) => ({ ...x, trafficBlocked: true }))
  }

  /** Opens the gate for [ip], unless a block came after the check began ([gen] = gateGen when it began) or the proxy isn't ours. */
  private async allowTraffic(ip: string | null, gen: number): Promise<boolean> {
    if (await this.checkProxyControl()) return false
    if (gen !== this.gateGen) {
      log.info('check result is stale (the session or upstream changed meanwhile); gate stays closed')
      return false
    }
    this.rt.cleanIp = ip
    this.rt.waitingForUser = false
    this.rt.restarting = false
    await openGate()
    this.update((x) => ({ ...x, trafficBlocked: false }))
    return true
  }

  // ---------- failures ----------

  /** Kill switch on: stay up with traffic blocked and keep retrying. Off: disconnect. Returns true if still up. */
  private async onProxyFailure(e: unknown): Promise<boolean> {
    const msg = this.describe(e)
    log.warn('proxy failure:', msg)
    const s = await loadSettings()
    if (s.killSwitch || this.rt.restarting) {
      this.update((x) => ({ ...x, phase: 'PROXY_DOWN', checking: false, message: `${msg} — ${x.trafficBlocked ? 'traffic blocked' : 'retrying'}` }))
      return true
    }
    await this.teardown()
    this.update(() => ({ ...idleStatus(), phase: 'ERROR', message: `${msg} — disconnected (kill switch is off)` }))
    return false
  }

  private describe(e: unknown): string {
    if (e instanceof ProxyAuthError || (e instanceof HelperError && e.code === 'auth')) {
      return `${this.rt.provider ? PROVIDER_LABEL[this.rt.provider] : 'Proxy'} rejected the proxy username/password (Settings → Providers)`
    }
    return (e as Error)?.message || String(e)
  }

  // ---------- probes ----------

  /** End-to-end check of the proxy and its credentials. Returns latency in ms. */
  private async probe(): Promise<number> {
    if (this.rt.via === 'helper') {
      if (!this.helper?.connected) throw new Error('Helper is not running')
      return this.helper.probe()
    }
    if (!this.rt.endpoint) throw new Error('Proxy is not set up')
    const start = performance.now()
    this.authRejected = false
    try {
      const status = await fetchWithin(PROBE_URL, 15_000, {}, async (r) => r.status)
      if (status === 407) throw new ProxyAuthError()
      if (isDeadExitStatus(status)) throw new ExitNodeError(`Proxy couldn't reach the probe site (${status})`)
      if (status < 200 || status > 299) throw new Error(`Unexpected response through proxy: ${status}`)
    } catch (e) {
      if (this.authRejected || e instanceof ProxyAuthError) throw new ProxyAuthError()
      if (e instanceof ExitNodeError) throw e
      throw new Error(`Proxy unreachable (${(e as Error).message})`)
    }
    return Math.round(performance.now() - start)
  }

  private async exitIp(): Promise<string> {
    let last: unknown
    for (const url of IP_ECHO) {
      try {
        const r = await fetchText(url, 20_000)
        if (!r.ok) throw new Error(`${r.status}`)
        const ip = parseEcho(r.body)
        if (ip) return ip
      } catch (e) { last = e }
    }
    throw new Error(`Could not determine exit IP: ${(last as Error)?.message ?? 'no answer'}`)
  }

  async checkReputation(ip: string, force: boolean): Promise<ReputationReport> {
    const hit = this.reports.get(ip)
    if (!force && hit && Date.now() - hit.checkedAt < REPORT_CACHE_MS) return hit
    const { apiKeys } = await loadSecrets()
    const http = sourceRequests(ip, apiKeys).map(async (req): Promise<SourceResult> => {
      try {
        const body = await this.sourceFetch(req.url, req.headers ?? {})
        return req.parse(body)
      } catch (e) {
        return failed(req.id, (e as Error).message || 'failed')
      }
    })
    const dns = DNSBL_ZONES.map(async ([id, zone]): Promise<SourceResult> => {
      const name = dnsblName(ip, zone)
      if (!name) return failed(id, 'IPv6 not supported')
      // No answer can mean "not listed" or "lookup failed": the test entry 127.0.0.2 tells which.
      const ask = (n: string) => this.lookupA(n).then((a) => (a.length ? a : null), () => null)
      const [answers, control] = await Promise.all([ask(name), ask(dnsblControlName(zone))])
      return interpretDnsbl(id, answers, control)
    })
    const report = aggregate(ip, await Promise.all([...http, ...dns]))
    // Nobody answered: ask again next time instead of blocking for the cache's whole hour.
    if (report.verdict !== 'UNKNOWN') this.reports.set(ip, report)
    return report
  }

  /** Reputation APIs: direct through the helper first (saves proxy GB), else / on failure through the proxy. */
  private async sourceFetch(url: string, headers: Record<string, string>): Promise<string> {
    const h = { Accept: 'application/json', ...headers }
    if (this.helper?.connected) {
      try {
        const r = await this.helper.call('fetch', { url, method: 'GET', headers: h }, 12_000)
        const body = String(r.body ?? '')
        if (Number(r.status) < 400 || body.trimStart().startsWith('{')) return body
      } catch { /* retry through the proxy */ }
    }
    const r = await fetchText(url, 20_000, { headers: h })
    // Error bodies are parsed only when they're JSON (API error objects), not proxy/HTML errors.
    if (!r.ok && !r.body.trimStart().startsWith('{')) throw new Error(`HTTP ${r.status}`)
    return r.body
  }

  /** A records for a DNSBL name: the system resolver via the helper, else DNS-over-HTTPS through the proxy. */
  private async lookupA(name: string): Promise<string[]> {
    if (this.helper?.connected) {
      try { return ((await this.helper.call('lookup', { name }, 8000)).addrs as string[]) ?? [] } catch (e) {
        if (e instanceof HelperError && e.code === 'nxdomain') return []
      }
    }
    let last: unknown
    for (const base of ['https://cloudflare-dns.com/dns-query', 'https://dns.google/resolve']) {
      try {
        const r = await fetchText(`${base}?name=${encodeURIComponent(name)}&type=A`, 8000, { headers: { Accept: 'application/dns-json' } })
        const j = JSON.parse(r.body) as { Status: number; Answer?: { type: number; data: string }[] }
        if (j.Status === 3) return []
        if (j.Status !== 0) throw new Error(`DNS status ${j.Status}`)
        return (j.Answer ?? []).filter((a) => a.type === 1).map((a) => a.data)
      } catch (e) { last = e }
    }
    throw last instanceof Error ? last : new Error('lookup failed')
  }

  // ---------- check + auto-rotate ----------

  /**
   * Verifies the proxy works, then exit IP + reputation. Tabs stay blocked until an IP passes (verdict below the
   * rotate threshold). With auto-rotate on, keeps switching sticky sessions until one does.
   */
  private launchCheck(force: boolean) {
    const token = ++this.checkToken
    this.lastCheckKick = Date.now()
    this.guard('check', this.runCheck(token, force))
  }

  /** Ends a running check: its result, and its failure, would be about a connection that is being replaced. */
  private cancelCheck() {
    this.checkToken++
    this.checkRunning = false
    if (this.rt.status.checking) this.update((x) => ({ ...x, checking: false }))
  }

  private async runCheck(token: number, force: boolean) {
    const alive = () => token === this.checkToken && isActive(this.rt.status.phase)
    this.checkRunning = true
    /** ISP proxies already checked by this run's auto-rotate. */
    const tried = new Set<string>()
    try {
      for (let attempt = 0; alive(); attempt++) {
        if (!this.rt.endpoint && this.rt.via !== 'helper') return
        // Someone else's proxy settings: probe and IP lookup would show their path, or the real IP.
        if (await this.checkProxyControl() || !alive()) return
        this.update((x) => ({ ...x, checking: true, rotationAttempt: attempt }))
        let gen = this.gateGen
        let latency: number
        try {
          latency = await this.probe()
        } catch (e) {
          if (!alive()) return
          this.update((x) => ({ ...x, checking: false }))
          // Under the lock: with the kill switch off this disconnects, never in the middle of a rebuild.
          await this.locked(async () => { if (alive()) await this.onProxyFailure(e) })
          return
        }
        if (!alive()) return
        this.update((x) => (x.phase === 'PROXY_DOWN' ? { ...x, phase: 'CONNECTED', message: undefined, latencyMs: latency } : { ...x, latencyMs: latency }))
        const s = await loadSettings()
        if (this.rt.builtWith) this.rt.builtWith.check = checkKey(s)
        if (!s.recheckOnConnect && !force) {
          // Checks are turned off: nothing to wait for.
          await this.allowTraffic(null, gen)
          this.update((x) => ({ ...x, checking: false }))
          return
        }
        let report: ReputationReport
        try {
          const ip = await this.exitIp()
          if (await this.checkProxyControl() || !alive()) return
          this.rt.ipCheckedAt = Date.now()
          if (ip !== this.rt.cleanIp) { await this.blockTraffic(); gen = this.gateGen } // new IP, or it changed under us (provider ended the session)
          if (gen !== this.gateGen) return
          this.update((x) => ({ ...x, exitIp: ip }))
          report = await this.checkReputation(ip, force)
        } catch (e) {
          if (!alive()) return
          await this.blockTraffic()
          if (alive()) this.update((x) => ({ ...x, checking: false, message: `Couldn't check the IP (${(e as Error).message}) — traffic blocked, retrying` }))
          return
        }
        // A New IP, session switch or rebuild while the reputation calls ran: this report is about the old IP.
        if (!alive() || gen !== this.gateGen) return
        this.update((x) => ({ ...x, report, checking: false }))
        if (report.verdict === 'UNKNOWN') {
          // A re-check of an IP that passed before leaves the gate open.
          this.update((x) => ({ ...x, message: `No IP risk source answered (ipapi.is, proxycheck.io or one with your key)${x.trafficBlocked ? ' — traffic blocked, retrying' : ''}` }))
          return
        }
        log.info(`exit IP ${report.ip}: ${report.verdict}${report.reasons.length ? ` (${report.reasons.map((r) => r.text).join('; ')})` : ''}`)
        if (SEVERITY[report.verdict] < SEVERITY[s.rotateThreshold]) {
          if (!(await this.allowTraffic(report.ip, gen))) return
          this.update((x) => ({ ...x, message: undefined }))
          if (attempt > 0) notify('IP reputation', `Found ${word(report.verdict)} IP ${report.ip} after ${attempt} rotation(s)`)
          return
        }
        await this.blockTraffic()
        const type = proxyTypeOf(s)
        const locked = ipLocked(s)
        if (locked || !s.autoRotate || (type === 'RESIDENTIAL' && !s.connection.sticky)) {
          // Keep IP: nothing changes on its own; a bad verdict waits for the user (as auto-rotate off does).
          this.rt.waitingForUser = true
          this.update((x) => ({ ...x, message: blockedMessage(report.verdict, s, locked) }))
          return
        }
        const account = (await loadSecrets()).accounts[s.provider]
        const cur = selectedProxy(s, account)
        if (type === 'RESIDENTIAL' || (type === 'MOBILE' && cur?.rotateUrl.trim())) {
          // No limit: keep rotating until an IP passes. After the first quick tries, pace them.
          if (attempt >= QUICK_ROTATIONS) {
            if (attempt === QUICK_ROTATIONS) notify('IP reputation', `No clean IP after ${attempt} tries — traffic blocked, still trying`)
            this.update((x) => ({ ...x, message: `No clean IP after ${attempt} tries — traffic blocked, trying again shortly` }))
            await new Promise((r) => setTimeout(r, ROTATION_PAUSE_MS))
            if (!alive()) return
          }
          if (type === 'RESIDENTIAL') await this.switchSession((x) => withSession(x, newSessionId()), alive)
          else await this.changeMobileIp(cur!)
          continue
        }
        // ISP (or mobile without a change-IP link): each of the other proxies once, then wait for the user.
        if (cur) tried.add(cur.id)
        const next = accountProxies(account, type).find((p) => !tried.has(p.id))
        if (!next) {
          this.rt.waitingForUser = true
          const n = tried.size
          this.update((x) => ({
            ...x,
            message: `${n > 1 ? `None of your ${n} ${PROXY_TYPE_LABEL[type]} proxies passed` : `IP is ${word(report.verdict)}`} — traffic blocked. Pick another IP.${type === 'ISP' && report.verdict === 'SUSPICIOUS' ? ISP_HINT : ''}`,
          }))
          return
        }
        await this.switchSession((x) => ({ ...x, proxyId: next.id }), alive)
      }
    } finally {
      if (token === this.checkToken) {
        this.checkRunning = false
        if (this.rt.status.checking) this.update((x) => ({ ...x, checking: false }))
      }
    }
  }

  /**
   * The exit IP can change behind a sticky session (its peer left, its lifetime ended) while everything works: look
   * quietly, and check the new IP when two lookups agree. Failed lookups mean nothing here.
   */
  private async watchIp() {
    if (this.watchingIp) return
    this.watchingIp = true
    this.rt.ipCheckedAt = Date.now()
    this.persist()
    try {
      const gen = this.gateGen, clean = this.rt.cleanIp
      const current = () => gen === this.gateGen && !this.checkRunning && this.rt.status.phase === 'CONNECTED' && !this.rt.status.trafficBlocked
      const ip = await this.exitIp()
      if (ip === clean || !current() || (await this.exitIp()) !== ip || !current()) return
      log.info('the exit IP changed, checking the new one')
      this.launchCheck(false)
    } catch { /* the health probe tells whether the proxy works */ } finally {
      this.watchingIp = false
    }
  }

  // ---------- health ----------

  private resetHealth() {
    this.fails = 0; this.deadExitProbes = 0; this.lastProbe = Date.now(); this.lastPing = 0; this.failedRepairs = 0
    this.seen = { conns: 0, connFails: 0 }; this.streak.reset()
    this.lastCounters = null; this.directRequests.clear()
  }

  private startHealth() {
    if (this.healthTimer) return
    this.healthTimer = setInterval(() => this.guard('health', this.healthTick()), TICK_MS)
  }

  private stopHealth() {
    if (this.healthTimer) clearInterval(this.healthTimer)
    this.healthTimer = null
  }

  /** Alarm fallback: the worker may have been suspended (direct mode has nothing keeping it alive). */
  async alarm() {
    await this.loaded
    if (!isActive(this.rt.status.phase)) return
    this.startHealth()
    await this.healthTick()
  }

  private healthBusy = false
  /** Another extension controls Chrome's proxy settings: our PAC doesn't apply. */
  private proxyTakenOver = false

  /** chrome.proxy.settings.onChange: someone else took the proxy settings, or gave them back. */
  async proxySettingsChanged(_level: string) {
    await this.loaded
    if (isActive(this.rt.status.phase)) await this.checkProxyControl()
  }

  /** Returns true while another extension has the proxy settings (nothing else to do then). */
  private async checkProxyControl(): Promise<boolean> {
    const other = await proxyControlledByOther().catch(() => false)
    if (other && !this.proxyTakenOver) {
      this.proxyTakenOver = true
      const s = await loadSettings()
      log.warn('another extension took over the proxy settings')
      this.cancelCheck()
      // Kill switch: block tabs (the gate still works), since they'd go wherever the other extension sends them.
      if (s.killSwitch || this.rt.restarting) await this.blockTraffic()
      this.update((x) => x) // says so, see update()
    } else if (!other && this.proxyTakenOver) {
      this.proxyTakenOver = false
      log.info('proxy settings are ours again')
      this.guard('proxy settings back', this.repair('proxy settings are back', true))
    }
    return other
  }

  /**
   * Every few seconds: are tabs' requests getting answers, is the VPN handshake fresh, latencies and traffic.
   * Every `healthIntervalSec`: an end-to-end probe. Proxy answers but traffic or VPN is broken → repair.
   */
  private async healthTick() {
    if (this.healthBusy || !isActive(this.rt.status.phase)) return
    this.healthBusy = true
    try {
      if (await this.checkProxyControl()) return
      const now = Date.now()
      const s = await loadSettings()
      const interval = clamp(s.healthIntervalSec, 10, 600) * 1000
      const down = this.rt.status.phase === 'PROXY_DOWN'
      let suspect: string | null = null
      const gateOpen = !this.rt.status.trafficBlocked
      const gen = this.gateGen

      let st: HelperStatus | null = null
      if (this.rt.via === 'helper' && this.helper?.connected) st = await this.helper.status().catch((e) => { log.warn('helper status', e); return null })

      // 1. Real traffic: only failures (across ≥2 hosts) and no answers for 20 s means tabs have no internet. Each
      // outcome is counted once, whenever the tick runs; helper mode counts a flow as working only once it got a
      // reply (`answered`), not when its dial succeeded.
      let failedHosts: number | undefined
      if (st) {
        const { ok, fail } = helperDelta(st, this.seen)
        this.seen = { conns: st.conns, connFails: st.connFails, answered: st.answered, unanswered: st.unanswered }
        if (ok > 0) this.failedRepairs = 0
        this.streak.addCounts(now, ok, fail)
        failedHosts = st.failedHosts
        this.trackSpeed(st, s.provider)
      } else {
        const events = this.directRequests.drain()
        if (events.some((e) => e.ok)) this.failedRepairs = 0
        this.streak.add(events)
        if (this.unsavedUsage.rx > 256 * 1024) void this.flushUsage()
      }
      if (!gateOpen) this.streak.reset()
      if (this.streak.failing(now, failedHosts)) suspect = "tabs' connections were failing"

      // 2. VPN: WireGuard re-handshakes every 2 minutes; an old handshake means the VPN path is dead.
      if (st && this.rt.status.chainName) {
        const age = st.handshakeAgeSec
        if ((age === undefined && now - this.chainStartedAt > 20_000) || (age !== undefined && age > 200)) suspect = 'VPN handshake lost'
        if (this.chainDns && now - this.lastPing > 10_000) {
          this.lastPing = now
          const ms = await this.helper!.vpnPing(this.chainDns)
          if (ms !== null) this.update((x) => ({ ...x, vpnPingMs: ms }))
        }
      }
      if (st?.rttMs) this.update((x) => ({ ...x, proxyPingMs: Math.round(st!.rttMs!) }))

      // Blocked with no check running (it failed, or the proxy dropped mid-check): check again.
      if (!gateOpen && !this.rt.waitingForUser && !this.checkRunning && this.rt.status.phase === 'CONNECTED' && now - this.lastCheckKick > 30_000) {
        this.launchCheck(false)
      }

      if (gateOpen && this.rt.status.phase === 'CONNECTED' && !this.checkRunning && s.recheckOnConnect
        && (proxyTypeOf(s) !== 'RESIDENTIAL' || s.connection.sticky) && now - this.rt.ipCheckedAt >= IP_WATCH_MS) void this.watchIp()

      const backoff = Math.min(5000 * (this.fails + 1), interval)
      if (!this.rt.via) {
        // Upstream never came up (no network / VPN down at connect): keep retrying.
        if (down && now - this.lastProbe >= backoff) { this.lastProbe = now; this.fails++; await this.repair('retrying', true) }
        return
      }
      // One failed probe while up: confirm within seconds, not a whole interval later (the gate and the two-failure
      // threshold for anything disruptive stay as they are).
      const wait = down ? backoff : this.fails > 0 ? Math.min(CONFIRM_MS, interval) : interval
      if (!suspect && now - this.lastProbe < wait) return
      this.lastProbe = now
      try {
        const ms = await this.probe()
        if (gen !== this.gateGen) return // rebuilt or blocked meanwhile: this probe says nothing about what runs now
        this.fails = 0; this.deadExitProbes = 0
        if (this.rt.status.message === CONFIRM_MESSAGE) this.update((x) => ({ ...x, message: undefined }))
        if (this.rt.status.phase === 'PROXY_DOWN') {
          this.update((x) => ({ ...x, phase: 'CONNECTED', message: 'Proxy reachable again' }))
          // The IP may be another one after an outage.
          this.launchCheck(false)
        }
        this.update((x) => ({ ...x, latencyMs: ms }))
        if (suspect) { this.streak.reset(); await this.repair(suspect) }
      } catch (e) {
        if (gen !== this.gateGen) return
        this.fails++
        const dead = e instanceof ExitNodeError || (e instanceof HelperError && e.code === 'refused')
        this.deadExitProbes = dead ? this.deadExitProbes + 1 : 0
        // Only rotating residential sessions: never a static ISP / mobile proxy, never with Keep IP.
        if (this.deadExitProbes >= DEAD_EXIT_PROBES && s.connection.sticky && proxyTypeOf(s) === 'RESIDENTIAL' && !ipLocked(s)) {
          // Repairs and reconnects reuse the same session, so they'd never get past a dead exit node.
          log.info(`exit node not answering (${(e as Error).message}), switching to a new session`)
          this.deadExitProbes = 0; this.fails = 0
          await this.switchSession((x) => withSession(x, newSessionId()))
          this.update((x) => ({ ...x, message: 'Exit IP stopped working — switched to a new one' }))
          this.launchCheck(false)
          return
        }
        const auth = e instanceof ProxyAuthError || (e instanceof HelperError && e.code === 'auth')
        if (this.fails === 1 && !auth && !down && !suspect) {
          log.info('health probe failed once, confirming:', (e as Error).message)
          this.update((x) => ({ ...x, message: CONFIRM_MESSAGE }))
        }
        if (this.fails >= 2 || auth || down || suspect) {
          const up = await this.locked(async () => gen === this.gateGen && isActive(this.rt.status.phase) && (await this.onProxyFailure(e)))
          if (!up) return
          if (!auth && (this.fails % 3 === 0 || suspect)) await this.repair(suspect ?? 'proxy unreachable', this.fails % 3 === 0)
        }
      }
    } finally {
      this.healthBusy = false
    }
  }

  private trackSpeed(st: HelperStatus, provider: Provider) {
    const prev = this.lastCounters
    this.lastCounters = { down: st.down, up: st.up }
    if (!prev) return
    const dDown = Math.max(0, st.down - prev.down), dUp = Math.max(0, st.up - prev.up)
    this.unsavedUsage.rx += dDown; this.unsavedUsage.tx += dUp
    this.update((x) => ({
      ...x, downBps: Math.round(dDown / (TICK_MS / 1000)), upBps: Math.round(dUp / (TICK_MS / 1000)),
      sessionDown: x.sessionDown + dDown, sessionUp: x.sessionUp + dUp,
    }))
    if (this.unsavedUsage.rx + this.unsavedUsage.tx > 256 * 1024) void this.flushUsage(provider)
  }

  private async flushUsage(provider = this.rt.provider) {
    const { rx, tx } = this.unsavedUsage
    this.unsavedUsage = { rx: 0, tx: 0 }
    if (provider) await addUsage(provider, rx, tx).catch(() => undefined)
  }

  /**
   * Rebuilds the VPN and upstream with the gate closed: the check that follows opens it for the exit IP it finds.
   * Rate-limited unless [force]; after three repairs that didn't help, reconnects from scratch. [needed] is asked again
   * under the lock (something else may have rebuilt meanwhile).
   */
  private async repair(reason: string, force = false, needed = () => true) {
    if (!isActive(this.rt.status.phase) || !needed()) return
    const now = Date.now()
    if (!force && now - this.lastRepairAt < 60_000) return
    this.lastRepairAt = now
    log.info('repairing connection:', reason)
    const retry = reason === 'retrying'
    if (!retry && this.failedRepairs >= 3) {
      this.failedRepairs = 0
      await this.connect()
      this.update((x) => ({ ...x, repairs: x.repairs + 1, message: x.phase === 'CONNECTED' ? `Reconnected (${reason})` : x.message }))
      return
    }
    if (!retry) this.failedRepairs++
    let done = false
    await this.locked(async () => {
      if (!isActive(this.rt.status.phase) || !needed()) return
      done = true
      this.cancelCheck()
      await this.blockTraffic()
      let s = await loadSettings()
      try {
        let secrets = await loadSecrets()
        if (s.chainEnabled && parseVpnExit(s.vpnExit)?.kind === 'mullvad' && reason.startsWith('VPN')) {
          // The device may have been removed on the Mullvad website: then this install is signed out (no silent
          // re-registration, which would take a slot) and the chain reports it.
          await this.verifyMullvadDevice()
          secrets = await loadSecrets()
        }
        s = await this.withSessionId(s)
        await this.rebuild(s, secrets)
        this.fails = 0
        this.update((x) => retry ? { ...x, phase: 'CONNECTED', message: undefined }
          : { ...x, phase: 'CONNECTED', repairs: x.repairs + 1, message: `Connection repaired (${reason})` })
      } catch (e) {
        await this.onProxyFailure(e)
      }
    })
    if (done) this.launchCheck(false)
  }
}

class ConfigError extends Error {}

/** APIs whose answers are larger than the helper's default limit (native messaging caps a message at 1 MiB). */
const BIG_ANSWERS = ['https://api.mullvad.net/app/v1/relays']
/** The most the helper's fetch returns. */
const BIG_MAX = 900 * 1024

/** What Chrome can't build at all: a chain other than [VPN?, PROXY], no account / proxy for the selection. */
function checkConfig(s: AppSettings, secrets: Secrets) {
  const chain = chromeChainProblem(s)
  if (chain) throw new ConfigError(chain)
  const type = proxyTypeOf(s)
  if (!accountReady(secrets.accounts[s.provider], type)) {
    throw new ConfigError(type === 'RESIDENTIAL' ? `Add your ${PROVIDER_LABEL[s.provider]} account first`
      : `Add a ${PROXY_TYPE_LABEL[type]} proxy for ${PROVIDER_LABEL[s.provider]} first (Settings → Providers)`)
  }
}

/** An endpoint nothing can be built from: missing or malformed host, port or login. */
function checkEndpoint(ep: Endpoint, s: AppSettings, fixed: boolean) {
  if (!ep.host.trim()) throw new ConfigError('Proxy host is empty')
  // The host goes into the PAC script: a stray `;` or space would add directives (e.g. a DIRECT fallback).
  if (!isHostName(ep.host.toLowerCase().replace(/\.$/, ''))) throw new ConfigError(`The proxy host “${ep.host}” isn't a valid host name or IP address (Settings → Providers)`)
  if (!Number.isInteger(ep.port) || ep.port < 0 || ep.port > 65535) throw new ConfigError('The proxy port is invalid (Settings → Providers)')
  if (!ep.port) throw new ConfigError('The proxy has no port (Settings → Providers)')
  if (!ep.username.trim() && s.provider !== 'GENERIC' && !fixed) throw new ConfigError('Username is empty')
}

// ---------- helpers ----------

const takenOverMessage = (blocked: boolean) =>
  `Another extension took over Chrome's proxy settings, so tabs don't go through ResProxy${blocked ? ' (traffic blocked)' : ''}. Turn that extension off.`

function word(v: Verdict) { return v.toLowerCase() }

const ISP_HINT = ' ISP IPs are often listed as hosting / datacenter; to accept them, set Protection → Accept an IP only if it is → Not bad.'

function blockedMessage(v: Verdict, s: AppSettings, locked: boolean): string {
  const type = proxyTypeOf(s)
  const next = locked ? ` Keep IP is on for ${PROXY_TYPE_LABEL[type]}: change it yourself with New IP.` : ' Click New IP.'
  return `IP is ${word(v)} — traffic blocked.${next}${type === 'ISP' && v === 'SUSPICIOUS' ? ISP_HINT : ''}`
}

/** Status line: provider and location, or provider and the selected ISP / mobile proxy. */
function profileName(s: AppSettings, account: Account | undefined): string {
  const st = selectedProxy(s, account)
  return `${PROVIDER_LABEL[s.provider]} · ${st ? staticLabel(st) : locationLabel(s.location)}`
}

function withTimeout<T>(p: Promise<T>, ms: number): Promise<T> {
  return new Promise((resolve, reject) => {
    const t = setTimeout(() => reject(new Error('timed out')), ms)
    p.then((v) => { clearTimeout(t); resolve(v) }, (e) => { clearTimeout(t); reject(e) })
  })
}

function gateScope(s: AppSettings) {
  return { bypassLan: s.bypassLan, splitMode: s.connection.siteSplitMode, sites: s.connection.sites }
}

function pac(s: AppSettings, directive: string) {
  return buildPac({ proxy: directive, bypassLan: s.bypassLan, splitMode: s.connection.siteSplitMode, sites: s.connection.sites, checkHosts: CHECK_HOSTS })
}

function pacDirective(ep: Endpoint, host: string) {
  const h = host.includes(':') ? `[${host}]` : host
  return `${ep.protocol === 'SOCKS5' ? 'SOCKS5' : 'PROXY'} ${h}:${ep.port}`
}

const NOTHING_BUILT: Keys = { routing: '', chain: '', upstream: '', check: '' }

const routingKey = (s: AppSettings) => JSON.stringify([s.bypassLan, s.connection.siteSplitMode, [...s.connection.sites].sort()])

/** What decides whether an exit IP passes, and what happens when it doesn't. */
const checkKey = (s: AppSettings) => JSON.stringify([s.rotateThreshold, s.recheckOnConnect, s.autoRotate, [...s.keepIp].sort()])

/** The path to the proxy: VPN, helper or not. A change needs a full rebuild, never just new proxy credentials. */
function chainKey(s: AppSettings, secrets: Secrets, prefs: LocalPrefs): string {
  const e = s.chainEnabled ? parseVpnExit(s.vpnExit) : null
  const vpn = !e ? '' : e.kind === 'wg' ? String(hash(secrets.vpnProfiles.find((p) => p.id === e.id)?.config ?? ''))
    : `${e.code}/${secrets.mullvad?.number ?? ''}`
  return JSON.stringify([s.chainEnabled, s.chainEnabled ? s.vpnExit : '', vpn, prefs.useHelper, chromeChainProblem(s)])
}

/** The proxy itself: account, product, place (residential) or the selected ISP / mobile proxy. */
function upstreamKey(s: AppSettings, secrets: Secrets): string {
  const c = s.connection
  const acc = secrets.accounts[s.provider]
  // The selected ISP / mobile proxy's connection fields only: an expiry or name update doesn't rebuild.
  const st = selectedProxy(s, acc)
  const fixed = st ? [st.id, st.host, st.httpPort, st.socksPort, st.username, st.password] : null
  const type = proxyTypeOf(s)
  return JSON.stringify([s.provider, c.protocol, c.sticky, c.lifetimeMinutes, c.gateways, acc?.username, acc?.password, type, fixed, type === 'RESIDENTIAL' ? sessionKey(s) : ''])
}

function hash(t: string) {
  let h = 0
  for (let i = 0; i < t.length; i++) h = (Math.imul(31, h) + t.charCodeAt(i)) | 0
  return h
}

/** One request with everything [read] takes from it within [ms]: a body that never ends must not hang a check or the lock. */
async function fetchWithin<T>(url: string, ms: number, init: RequestInit, read: (r: Response) => Promise<T>): Promise<T> {
  const ctl = new AbortController()
  try {
    return await withTimeout(fetch(url, { ...init, cache: 'no-store', credentials: 'omit', signal: ctl.signal }).then(read), ms)
  } finally {
    ctl.abort() // on a timeout, and for a body nobody read
  }
}

const fetchText = (url: string, ms: number, init: RequestInit = {}) =>
  fetchWithin(url, ms, init, async (r) => ({ ok: r.ok, status: r.status, body: await r.text() }))

/** Response refuses a body, even an empty one, for these. */
const textResponse = (status: number, body: string) => new Response([204, 205, 304].includes(status) ? null : body, { status })

/**
 * Chrome caches proxy credentials per proxy host and keeps sending them, so a new session's credentials would
 * never be used. Clearing the proxy site's browsing data (cookies) also clears its HTTP auth cache entries.
 * Side effect: cookies of the provider's own site (e.g. a dashboard login on iproyal.com) are removed too.
 */
async function clearProxyAuthCache(host: string) {
  if (!chrome.browsingData) return
  const h = host.replace(/\.$/, '')
  const name = h.includes(':') ? `[${h}]` : h
  try {
    await chrome.browsingData.remove({ origins: [`https://${name}`, `http://${name}`] }, { cookies: true })
  } catch (e) {
    log.warn('clear auth cache', e)
  }
}
