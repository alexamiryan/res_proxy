import { render } from 'preact'
import { useState } from 'preact/hooks'
import { PROVIDERS, PROVIDER_LABEL, PROXY_TYPE_LABEL, accountProxies, activeChainOf, chromeChainProblem, ipLocked, proxyTypeOf, selectedProxy, staticLabel, type AppSettings } from '../core/models'
import { SOURCE_LABEL, type ReputationReport } from '../core/reputation'
import { flagEmoji } from '../core/locations'
import { isActive, type TunnelStatus, type UiState } from '../shared/protocol'
import { formatBytes, openOptions, send, useStatus, useUiState } from './api'
import { ConfirmTwice, VerdictChip } from './components'
import { BalanceLine, IpPicker, LocationPicker, ProxyPicker, VpnPicker, proxyChoices } from './pickers'

/** Whether New IP can do anything for the current selection, and the button's tooltip. */
function newIpState(state: UiState): { ok: boolean; title: string } {
  const s = state.settings
  const type = proxyTypeOf(s)
  const account = state.accounts[s.provider]
  const n = accountProxies(account, type).length
  if (type === 'RESIDENTIAL') return s.connection.sticky ? { ok: true, title: 'Get a new sticky session' } : { ok: false, title: 'Turn on Sticky IP to rotate' }
  if (type === 'MOBILE' && selectedProxy(s, account)?.rotateUrl.trim()) return { ok: true, title: "Change the modem's IP with its change-IP link" }
  return n > 1 ? { ok: true, title: `Switch to your next ${PROXY_TYPE_LABEL[type]} proxy` }
    : { ok: false, title: `Only one ${PROXY_TYPE_LABEL[type]} proxy${type === 'MOBILE' ? ' and no change-IP link' : ''}` }
}

function Popup() {
  const [state] = useUiState()
  const st = useStatus()
  const [err, setErr] = useState('')
  const [confirmRotate, setConfirmRotate] = useState(false)
  if (!state) return <div class="popup loading">Loading…</div>
  const hasAccount = proxyChoices(state).length > 0
  const s = state.settings
  const type = proxyTypeOf(s)
  const newIp = newIpState(state)
  const cur = selectedProxy(s, state.accounts[s.provider])

  const act = (type: 'connect' | 'disconnect' | 'rotate' | 'recheck' | 'restart') => {
    setErr('')
    send({ type }).catch((e: Error) => setErr(e.message))
  }

  return (
    <div class="popup">
      <header class="top">
        <img src="icons/icon32.png" alt="" width={20} height={20} />
        <h1>ResProxy</h1>
        <button class="icon-btn" title="Settings" aria-label="Settings" onClick={() => openOptions()}>⚙</button>
      </header>

      {!hasAccount ? (
        <section class="card">
          <h2>Get started</h2>
          <p>Add your proxy provider:</p>
          <div class="stack">
            {PROVIDERS.map((p) => <button class="btn" onClick={() => openOptions(`provider/${p}`)}>Set up {PROVIDER_LABEL[p]}</button>)}
          </div>
          <p>Or import a backup from the Android app or another browser:</p>
          <button class="btn primary" onClick={() => openOptions('backup')}>Import backup</button>
        </section>
      ) : (
        <>
          <Power st={st} onToggle={() => act(isActive(st.phase) ? 'disconnect' : 'connect')} onRestart={() => act('restart')} />
          {(st.message || err) && <p class={`status-msg${st.phase === 'ERROR' || err || st.phase === 'PROXY_DOWN' ? ' bad' : ''}`}>{err || st.message}</p>}
          {isActive(st.phase) && st.incognitoDirect && (
            <p class="status-msg bad">Incognito windows don't go through ResProxy (they use your real IP).{' '}
              <button class="link" onClick={() => void send({ type: 'openExtensionPage' })}>Allow in Incognito</button>, then reconnect.</p>
          )}
          {state.secretsError && <p class="status-msg bad">{state.secretsError}. <button class="link" onClick={() => openOptions('backup')}>Settings</button></p>}
          <ChainPicker s={s} />

          <section class="card">
            <h2>{type === 'RESIDENTIAL' ? 'Proxy and location' : 'Proxy'}</h2>
            <ProxyPicker state={state} />
            {type === 'RESIDENTIAL' ? <LocationPicker state={state} compact /> : <IpPicker state={state} />}
            <BalanceLine state={state} provider={s.provider} />
          </section>

          <section class="card">
            <VpnPicker state={state} />
          </section>

          {isActive(st.phase) && <ExitCard st={st} />}
          {isActive(st.phase) && st.report && <ReputationCard report={st.report} attempt={st.rotationAttempt} checking={st.checking} />}
          {isActive(st.phase) && (
            <div class="actions">
              <button class="btn" disabled={st.phase === 'ROTATING' || !newIp.ok} title={newIp.title}
                onClick={() => (ipLocked(s) ? setConfirmRotate(true) : act('rotate'))}>New IP</button>
              <button class="btn" disabled={st.checking} onClick={() => act('recheck')}>Re-check</button>
            </div>
          )}
          {confirmRotate && (
            <ConfirmTwice title="Change the IP?" confirm="Change IP"
              text={<p>Keep IP is on for {PROXY_TYPE_LABEL[type]} proxies{cur ? ` (now ${staticLabel(cur)})` : ''}. Sites you're logged in to will see a different IP.</p>}
              again={<p>{type === 'MOBILE' && cur?.rotateUrl.trim() ? "The modem gets a new IP; the current one can't be brought back." : `Switches to your next ${PROXY_TYPE_LABEL[type]} proxy.`}</p>}
              onCancel={() => setConfirmRotate(false)} onConfirm={() => { setConfirmRotate(false); act('rotate') }} />
          )}
        </>
      )}
    </div>
  )
}

/** Saved chains (from the phone apps); Chrome builds only [VPN?, proxy], the others are marked and refused. */
function ChainPicker({ s }: { s: AppSettings }) {
  const problem = chromeChainProblem(s)
  if (s.chains.length < 2 && !problem) return null
  const active = activeChainOf(s)
  const supported = (id: string) => !chromeChainProblem({ ...s, activeChain: id })
  return (
    <section class="card">
      <label class="field">
        <span class="field-label">Chain</span>
        <select value={active.id} onChange={(e) => void send({ type: 'updateSettings', patch: { activeChain: (e.target as HTMLSelectElement).value } })}>
          {s.chains.map((c) => <option value={c.id}>{c.name || 'Chain'}{supported(c.id) ? '' : ' (phone only)'}</option>)}
        </select>
      </label>
      {problem && <p class="hint warn">{problem}</p>}
    </section>
  )
}

function Power({ st, onToggle, onRestart }: { st: TunnelStatus; onToggle: () => void; onRestart: () => void }) {
  const on = isActive(st.phase)
  const title = st.phase === 'CONNECTED' ? (st.trafficBlocked ? (st.checking ? 'Checking the IP…' : 'Traffic blocked') : 'Connected')
    : st.phase === 'CONNECTING' ? 'Connecting…'
      : st.phase === 'ROTATING' ? 'Getting a new IP…'
        : st.phase === 'PROXY_DOWN' ? `Proxy unreachable${st.trafficBlocked ? ' — traffic blocked' : ''}`
          : st.phase === 'ERROR' ? 'Not connected' : 'Disconnected'
  const tone = st.phase === 'CONNECTED' && !st.trafficBlocked ? 'ok' : on ? (st.phase === 'PROXY_DOWN' || (st.trafficBlocked && !st.checking && st.phase === 'CONNECTED') ? 'bad' : 'busy') : 'off'
  return (
    <section class={`power tone-${tone}`}>
      <button class="power-btn" aria-pressed={on} aria-label={on ? 'Disconnect' : 'Connect'} onClick={onToggle}>⏻</button>
      {/* Rebuilds the whole connection; traffic stays blocked until the new IP passes its check. */}
      {on && <button class="restart-btn" title="Restart" aria-label="Restart" onClick={onRestart}>↻</button>}
      <div>
        <div class="power-title">{title}</div>
        {on && st.profileName && <div class="power-sub">{st.profileName}{st.via === 'helper' ? ' · via helper' : ''}</div>}
        {on && st.via === 'helper' && st.phase === 'CONNECTED' && (
          <div class="power-sub">↓ {formatBytes(st.downBps)}/s ↑ {formatBytes(st.upBps)}/s · {formatBytes(st.sessionDown + st.sessionUp)} this session</div>
        )}
      </div>
    </section>
  )
}

function ExitCard({ st }: { st: TunnelStatus }) {
  const g = st.report?.geo
  const place = [g?.city, g?.region, g?.country].filter(Boolean).join(', ')
  return (
    <section class="card">
      <h2>Exit IP</h2>
      <div class="ip">{st.exitIp ?? (st.checking ? 'Checking…' : '—')}</div>
      {g && <div>{flagEmoji(g.countryCode)} {place}</div>}
      {g?.isp && <div class="muted">{g.isp}{g.asn ? ` · ${g.asn}` : ''}{g.connectionType ? ` · ${g.connectionType}` : ''}</div>}
      {st.chainName && <div class="muted">Through VPN: {st.chainName}</div>}
      <div class="muted small">
        {st.latencyMs !== undefined && <>Round trip {st.latencyMs} ms</>}
        {st.vpnPingMs !== undefined && <> · VPN ping {st.vpnPingMs} ms</>}
        {st.proxyPingMs !== undefined && <> · proxy ping {st.proxyPingMs} ms</>}
      </div>
    </section>
  )
}

function ReputationCard({ report, attempt, checking }: { report: ReputationReport; attempt: number; checking: boolean }) {
  const [open, setOpen] = useState(false)
  const ok = report.results.filter((r) => r.ok).length
  return (
    <section class="card">
      <h2>IP reputation <VerdictChip verdict={report.verdict} />{checking && attempt > 0 && <span class="muted small">  rotation {attempt}</span>}</h2>
      {report.reasons.length === 0 && report.verdict === 'CLEAN' && <p class="muted">No abuse reports, blacklist hits or datacenter flags.</p>}
      <ul class="reasons">{report.reasons.map((r) => <li class={`v-${r.verdict.toLowerCase()}`}>{r.text}</li>)}</ul>
      {report.proxyFlags > 0 && <p class="muted small">Detected as a proxy by {report.proxyFlags} source(s) — normal for residential proxies.</p>}
      <button class="link" aria-expanded={open} onClick={() => setOpen(!open)}>{ok}/{report.results.length} sources answered {open ? '▴' : '▾'}</button>
      {open && (
        <table class="sources">
          <tbody>
            {report.results.map((r) => (
              <tr>
                <td>{SOURCE_LABEL[r.source]}</td>
                <td>{!r.ok ? <span class="bad">{r.error}</span> : [
                  r.listed !== undefined && (r.listed ? 'listed' : 'not listed'),
                  r.score !== undefined && `score ${r.score}`,
                  r.riskLabel && `risk ${r.riskLabel}`,
                  r.proxy && 'proxy', r.vpn && 'VPN', r.tor && 'Tor', r.datacenter && 'datacenter',
                  r.note,
                ].filter(Boolean).join(' · ') || 'ok'}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </section>
  )
}

render(<Popup />, document.getElementById('app')!)
