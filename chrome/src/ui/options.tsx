import { render } from 'preact'
import { useEffect, useState } from 'preact/hooks'
import {
  type Account, type AppSettings, type ApiKeys, type Provider, type ProxyType, type StaticProxy, type VpnProfile, MAX_LIFETIME_MINUTES, PROVIDERS,
  PROVIDER_INFO, PROVIDER_LABEL, PROXY_TYPES, PROXY_TYPE_LABEL, accountProxies, emptyAccount, emptyStaticProxy, proxyTypeOf, randomId, readyTypes,
  selectedProxy, staticLabel,
} from '../core/models'
import { baseUsername, buildEndpoint, parseProxyLine, presetOf, profileFrom } from '../core/presets'
import { balanceSummary, fmtDate, hasBalanceApi } from '../core/providers'
import { type MullvadDeviceInfo, parseWireGuard, wgEndpoint } from '../core/vpn'
import { normalizeSite } from '../core/pac'
import { placeholderKeys } from '../core/mask'
import type { BackupPreview, HelperInfo, UiState } from '../shared/protocol'
import { formatBytes, send, useUiState } from './api'
import { Confirm, ErrorText, Group, Hint, NumberField, Row, Segmented, SwitchRow, TextField } from './components'
import { BalanceLine, IpPicker, LocationPicker, ProxyPicker, VpnPicker, expiryText } from './pickers'

type Page = 'providers' | 'location' | 'vpn' | 'split' | 'protection' | 'reputation' | 'backup' | 'usage' | 'advanced' | 'helper'
const PAGES: [Page, string][] = [
  ['providers', 'Providers'], ['location', 'Proxy & location'], ['vpn', 'VPN'], ['split', 'Split tunnelling'], ['protection', 'Protection'],
  ['reputation', 'IP reputation'], ['backup', 'Backup & transfer'], ['usage', 'Data usage'], ['advanced', 'Advanced'], ['helper', 'Helper app'],
]

/** Build stamp written by build.mjs (shown so it's clear which build is loaded). */
let BUILD = ''
void fetch('build.json', { cache: 'no-store' }).then((r) => r.json()).then((b: { built?: string }) => { BUILD = b.built ?? '' }).catch(() => undefined)

const patch = (p: Partial<AppSettings>) => send({ type: 'updateSettings', patch: p })

function useHash(): [string, (h: string) => void] {
  const [h, set] = useState(location.hash.slice(1))
  useEffect(() => {
    const l = () => set(location.hash.slice(1))
    addEventListener('hashchange', l)
    return () => removeEventListener('hashchange', l)
  }, [])
  return [h, (x) => { location.hash = x }]
}

function Options() {
  const [state] = useUiState()
  const [hash, go] = useHash()
  const [helper, setHelper] = useState<HelperInfo | null>(null)
  const checkHelper = () => {
    setHelper(null)
    void send<HelperInfo>({ type: 'helperInfo' }).then(setHelper, (e: Error) => setHelper({ installed: false, error: `extension background: ${e.message}` }))
  }
  useEffect(checkHelper, [])
  if (!state) return <div class="loading">Loading…</div>
  const st: UiState = { ...state, helper: helper ?? state.helper }
  const [page, arg] = hash.split('/') as [Page | 'provider' | 'account' | 'accounts', string | undefined]
  // `account/X` and `accounts`: links from older builds.
  const editing = page === 'provider' || page === 'account'
  const current: Page = editing || page === 'accounts' ? 'providers' : PAGES.some(([p]) => p === page) ? (page as Page) : 'providers'

  return (
    <div class="options">
      <nav class="sidenav" aria-label="Settings">
        <div class="brand"><img src="icons/icon32.png" alt="" width={24} height={24} /> ResProxy</div>
        <div class="build muted small">v{chrome.runtime.getManifest().version}{BUILD ? ` · build ${BUILD}` : ''}</div>
        {PAGES.map(([p, label]) => <a href={`#${p}`} class={p === current ? 'on' : ''} aria-current={p === current ? 'page' : undefined}>{label}</a>)}
      </nav>
      <main class="content">
        {current === 'providers' && <ProvidersPage state={st} provider={editing ? (arg as Provider) : undefined} go={go} />}
        {current === 'location' && (
          <Group title="Proxy and location">
            <div class="form">
              <ProxyPicker state={st} />
              {proxyTypeOf(st.settings) === 'RESIDENTIAL' ? <LocationPicker state={st} /> : <IpPicker state={st} />}
              <BalanceLine state={st} provider={st.settings.provider} />
            </div>
          </Group>
        )}
        {current === 'vpn' && <VpnPage state={st} />}
        {current === 'split' && <SplitPage s={st.settings} />}
        {current === 'protection' && <ProtectionPage state={st} />}
        {current === 'reputation' && <ReputationPage keys={st.apiKeys} />}
        {current === 'backup' && <BackupPage state={st} />}
        {current === 'usage' && <UsagePage state={st} />}
        {current === 'advanced' && <AdvancedPage state={st} />}
        {current === 'helper' && <HelperPage state={st} helper={helper} recheck={checkHelper} />}
      </main>
    </div>
  )
}

// ---------- providers ----------

function typeSummary(state: UiState, p: Provider): string {
  const a = state.accounts[p]
  return PROVIDER_INFO[p].types.map((t) => {
    if (t === 'RESIDENTIAL') return `${PROXY_TYPE_LABEL[t]}${a?.username.trim() ? ` (${baseUsername(p, a.username)})` : ''}`
    const n = accountProxies(a, t).length
    return `${PROXY_TYPE_LABEL[t]}${n ? ` (${n})` : ''}`
  }).join(' · ')
}

function ProvidersPage({ state, provider, go }: { state: UiState; provider?: Provider; go: (h: string) => void }) {
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState('')
  if (provider && PROVIDERS.includes(provider)) return <ProviderEditor state={state} provider={provider} onDone={() => go('providers')} />
  const withApi = PROVIDERS.some((p) => hasBalanceApi(state.accounts[p]))
  return (
    <>
      <Group title="Providers">
        {PROVIDERS.map((p) => {
          const ready = readyTypes(state.accounts[p])
          const bal = balanceSummary(state.balances[p])
          return (
            <Row title={PROVIDER_LABEL[p]} sub={<>{typeSummary(state, p)}{bal && <><br />{bal}</>}{!ready.length && <><br />Not set up</>}</>} onClick={() => go(`provider/${p}`)}>
              {state.settings.provider === p && ready.length ? <span class="chip">In use</span> : <span class="chev">›</span>}
            </Row>
          )
        })}
        {withApi && (
          <div class="form">
            <div class="actions">
              <button class="btn" disabled={busy} onClick={() => {
                setBusy(true); setErr('')
                send({ type: 'refreshBalances' }).catch((e: Error) => setErr(e.message)).finally(() => setBusy(false))
              }}>{busy ? 'Refreshing…' : 'Refresh balances'}</button>
            </div>
            <ErrorText>{err}</ErrorText>
          </div>
        )}
      </Group>
      <Hint>Stored encrypted in this browser only. Use Backup & transfer to copy them to Android or another browser.</Hint>
    </>
  )
}

function ProviderEditor({ state, provider, onDone }: { state: UiState; provider: Provider; onDone: () => void }) {
  const info = PROVIDER_INFO[provider]
  const a = state.accounts[provider]
  const [confirmDelete, setConfirmDelete] = useState(false)
  /** After adding the first usable login / proxy: use it if the current selection can't connect. */
  const adopt = async (type: ProxyType) => {
    const s = state.settings
    if (!readyTypes(state.accounts[s.provider]).includes(proxyTypeOf(s))) await send({ type: 'selectProxy', provider, proxyType: type })
  }
  return (
    <>
      <button class="link" onClick={onDone}>‹ Providers</button>
      <h2 class="page-title">{info.label}</h2>
      {hasBalanceApi(a) && <BalanceGroup state={state} provider={provider} />}
      {info.types.includes('RESIDENTIAL') && <ResidentialLogin state={state} provider={provider} adopt={adopt} />}
      {info.types.filter((t) => t !== 'RESIDENTIAL').map((t) => <ProxyList state={state} provider={provider} type={t} adopt={adopt} />)}
      {(info.api.apiToken || info.api.apiToken2 || info.api.dashboardLogin) && <ApiGroup state={state} provider={provider} />}
      {a && (
        <div class="actions">
          <button class="btn danger" onClick={() => setConfirmDelete(true)}>Remove {info.label}</button>
        </div>
      )}
      <Hint>Stored encrypted in this browser only.</Hint>
      {confirmDelete && (
        <Confirm title={`Remove ${info.label}?`} text="Its login, proxies and API credentials are deleted from this browser." confirm="Remove" danger
          onCancel={() => setConfirmDelete(false)} onConfirm={() => { void send({ type: 'deleteAccount', provider }).then(onDone) }} />
      )}
    </>
  )
}

function BalanceGroup({ state, provider }: { state: UiState; provider: Provider }) {
  const b = state.balances[provider]
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState('')
  const text = balanceSummary(b)
  return (
    <Group title="Balance">
      <Row title={text || (b ? 'No figures yet' : 'Not fetched yet')}
        sub={<>{b?.fetchedAt ? `Updated ${new Date(b.fetchedAt).toLocaleString()}` : 'Fetched about hourly'}{b?.error && <><br /><span class="bad">{b.error}</span></>}</>}>
        <button class="btn small" disabled={busy} onClick={() => {
          setBusy(true); setErr('')
          send({ type: 'refreshBalances' }).catch((e: Error) => setErr(e.message)).finally(() => setBusy(false))
        }}>{busy ? 'Refreshing…' : 'Refresh'}</button>
      </Row>
      {provider === 'GEONODE' && <div class="form"><Hint>Geonode reports traffic used, not what's left, so there's no low-traffic alert.</Hint></div>}
      {err && <div class="form"><ErrorText>{err}</ErrorText></div>}
    </Group>
  )
}

function ResidentialLogin({ state, provider, adopt }: { state: UiState; provider: Provider; adopt: (t: ProxyType) => Promise<void> }) {
  const a = state.accounts[provider] ?? emptyAccount(provider)
  const [username, setUsername] = useState(a.username)
  const [password, setPassword] = useState(a.password)
  const [err, setErr] = useState('')
  const [saved, setSaved] = useState(false)
  const gw = state.settings.connection.gateways[provider] ?? { host: '', port: 0 }
  const [host, setHost] = useState(gw.host)
  const [port, setPort] = useState(gw.port ? String(gw.port) : '')
  const looksLikeEmail = /@.+\./.test(username) && !username.includes(':')
  const setLogin = (k: 'username' | 'password', v: string) => {
    setSaved(false)
    const line = parseProxyLine(v)
    if (line) {
      setUsername(line.username); setPassword(line.password)
      if (provider === 'GENERIC' && line.host) { setHost(line.host); setPort(String(line.port ?? '')) }
      return
    }
    if (k === 'username') setUsername(v)
    else setPassword(v)
  }
  const save = async () => {
    setErr('')
    if (!username.trim()) { setErr('Enter the proxy username'); return }
    if (provider === 'GENERIC' && !host.trim()) { setErr('Enter the proxy host'); return }
    try {
      await send({ type: 'patchAccount', provider, patch: { username: username.trim(), password } })
      const p = Number(port) || 0
      if (host.trim() !== gw.host || p !== gw.port) {
        await patch({ connection: { ...state.settings.connection, gateways: { ...state.settings.connection.gateways, [provider]: { host: host.trim(), port: p } } } })
      }
      await adopt('RESIDENTIAL')
      setSaved(true)
    } catch (e) { setErr((e as Error).message) }
  }
  return (
    <Group title={PROVIDER_INFO[provider].types.length > 1 ? 'Residential login' : 'Proxy login'}>
      <div class="form">
        {provider === 'GENERIC' && (
          <div class="two">
            <TextField label="Proxy host" value={host} onSave={setHost} debounceMs={0} />
            <TextField label="Port" value={port} onSave={setPort} debounceMs={0} />
          </div>
        )}
        <TextField label="Proxy username" value={username} onSave={(v) => setLogin('username', v)} debounceMs={0} />
        {looksLikeEmail && provider !== 'GENERIC' && <p class="hint warn">This looks like your website login email. The proxy username is a different, generated value.</p>}
        <TextField label="Proxy password" type="password" value={password} onSave={(v) => setLogin('password', v)} debounceMs={0} />
        <Hint>You can paste a whole proxy line (host:port:user:pass or user:pass@host:port).</Hint>
        <ErrorText>{err}</ErrorText>
        {saved && <p class="hint ok">Saved.</p>}
        <div class="actions"><button class="btn primary" onClick={() => void save()}>Save login</button></div>
      </div>
    </Group>
  )
}

/** ISP or mobile proxies of one provider: paste many lines at once, edit, delete; mobileproxy.space imports its own. */
function ProxyList({ state, provider, type, adopt }: { state: UiState; provider: Provider; type: ProxyType; adopt: (t: ProxyType) => Promise<void> }) {
  const a = state.accounts[provider]
  const list = accountProxies(a, type)
  const info = PROVIDER_INFO[provider]
  const [text, setText] = useState('')
  const [msg, setMsg] = useState('')
  const [err, setErr] = useState('')
  const [busy, setBusy] = useState(false)
  const [edit, setEdit] = useState<StaticProxy | null>(null)
  const [del, setDel] = useState<StaticProxy | null>(null)
  const b = state.balances[provider]
  const plan = type === 'ISP' ? b?.ispExpiry : b?.mobileExpiry
  const run = async (f: () => Promise<string>) => {
    setErr(''); setMsg(''); setBusy(true)
    try { setMsg(await f()) } catch (e) { setErr((e as Error).message) } finally { setBusy(false) }
  }
  return (
    <Group title={`${PROXY_TYPE_LABEL[type]} proxies`}>
      {list.map((p) => (
        <Row title={staticLabel(p)} sub={[
          p.name.trim() ? p.host : '',
          p.httpPort ? `HTTP ${p.httpPort}` : '', p.socksPort ? `SOCKS5 ${p.socksPort}` : '',
          p.country.toUpperCase(), p.rotateUrl ? 'change-IP link' : '', p.remoteId ? `from ${info.label}` : '',
          expiryText(p.expiresAt || plan || 0),
        ].filter(Boolean).join(' · ')}>
          {state.settings.provider === provider && proxyTypeOf(state.settings) === type && selectedProxy(state.settings, a)?.id === p.id && <span class="chip">In use</span>}
          <button class="btn small" onClick={() => setEdit(p)}>Edit</button>
          <button class="btn small danger" onClick={() => setDel(p)}>Delete</button>
        </Row>
      ))}
      <div class="form">
        {list.length === 0 && <Hint>No {PROXY_TYPE_LABEL[type]} proxies yet.</Hint>}
        {info.importsProxies && (
          <div class="actions" style="justify-content:flex-start">
            <button class="btn primary" disabled={busy || !a?.apiToken.trim()} onClick={() => void run(async () => {
              const n = await send<number>({ type: 'importProxies', provider })
              await adopt(type)
              return `${n} proxies from ${info.label}. Ones you added by hand are kept.`
            })}>Refresh from provider</button>
            {!a?.apiToken.trim() && <span class="hint">Enter the API token below first.</span>}
          </div>
        )}
        <TextField label="Paste proxies, one per line" value={text} onSave={setText} debounceMs={0} multiline mono
          placeholder={'host:port:user:pass\nuser:pass@host:port\nsocks5://user:pass@host:port  https://change-ip-link'} />
        <Hint>
          A link after a proxy (separated by a space) is its change-IP link.{provider === 'IPROYAL' && type === 'ISP' ? ' IPRoyal ISP: the HTTP (12323) and SOCKS5 (12324) ports are both filled in.' : ''} Proxies already in the list are updated.
        </Hint>
        <div class="actions">
          <button class="btn" onClick={() => setEdit(emptyStaticProxy(type))}>Add one by hand</button>
          {/* A text or CSV file with one proxy per line (an order exported from the dashboard). */}
          <label class={`btn${busy ? ' disabled' : ''}`}>
            Load from file
            <input type="file" accept=".txt,.csv,.tsv,text/plain,text/csv" style="display:none" disabled={busy}
              onChange={(e) => {
                const input = e.currentTarget
                const file = input.files?.[0]
                input.value = ''
                if (!file) return
                void run(async () => {
                  if (file.size > 1 << 20) throw new Error('The file is larger than 1 MB.')
                  const n = await send<number>({ type: 'addProxies', provider, proxyType: type, text: await file.text() })
                  if (!n) throw new Error(`No proxies found in ${file.name} (one per line: host:port:username:password, or CSV).`)
                  await adopt(type)
                  return `Loaded ${n} ${n === 1 ? 'proxy' : 'proxies'} from ${file.name}.`
                })
              }} />
          </label>
          <button class="btn primary" disabled={busy || !text.trim()} onClick={() => void run(async () => {
            const n = await send<number>({ type: 'addProxies', provider, proxyType: type, text })
            setText('')
            await adopt(type)
            return `Added ${n} ${n === 1 ? 'proxy' : 'proxies'}.`
          })}>Add pasted</button>
        </div>
        {msg && <p class="hint ok">{msg}</p>}
        <ErrorText>{err}</ErrorText>
      </div>
      {edit && <StaticProxyEditor provider={provider} proxy={edit} onClose={() => setEdit(null)} onSaved={() => void adopt(type)} />}
      {del && <Confirm title={`Delete ${staticLabel(del)}?`} confirm="Delete" danger onCancel={() => setDel(null)}
        text={del.remoteId && info.importsProxies ? `“Refresh from provider” brings it back while ${info.label} still lists it.` : undefined}
        onConfirm={() => { void send({ type: 'deleteProxy', provider, id: del.id }); setDel(null) }} />}
    </Group>
  )
}

function StaticProxyEditor({ provider, proxy, onClose, onSaved }: { provider: Provider; proxy: StaticProxy; onClose: () => void; onSaved: () => void }) {
  const [p, setP] = useState(proxy)
  const [err, setErr] = useState('')
  const set = <K extends keyof StaticProxy>(k: K, v: StaticProxy[K]) => setP((x) => ({ ...x, [k]: v }))
  const portOf = (v: string) => Math.max(0, Math.min(65535, Math.round(Number(v)) || 0))
  const save = () => {
    setErr('')
    void send({ type: 'saveProxy', provider, proxy: { ...p, host: p.host.trim(), rotateUrl: p.rotateUrl.trim(), country: p.country.trim().toLowerCase() } })
      .then(() => { onSaved(); onClose() }, (e: Error) => setErr(e.message))
  }
  return (
    <div class="modal-back" onClick={onClose}>
      <div class="modal wide" role="dialog" aria-modal="true" aria-label={`${PROXY_TYPE_LABEL[p.type]} proxy`} onClick={(e) => e.stopPropagation()}>
        <h3>{PROXY_TYPE_LABEL[p.type]} proxy</h3>
        <TextField label="Name (optional)" value={p.name} onSave={(v) => set('name', v)} debounceMs={0} autoFocus />
        <TextField label="Host" value={p.host} onSave={(v) => set('host', v)} debounceMs={0} />
        <div class="two even">
          <TextField label="HTTP port (0 = none)" value={String(p.httpPort)} onSave={(v) => set('httpPort', portOf(v))} debounceMs={0} />
          <TextField label="SOCKS5 port (0 = none)" value={String(p.socksPort)} onSave={(v) => set('socksPort', portOf(v))} debounceMs={0} />
        </div>
        <TextField label="Username" value={p.username} onSave={(v) => set('username', v)} debounceMs={0} />
        <TextField label="Password" type="password" value={p.password} onSave={(v) => set('password', v)} debounceMs={0} />
        <TextField label="Country code (optional, e.g. us)" value={p.country} onSave={(v) => set('country', v)} debounceMs={0} />
        {p.type === 'MOBILE' && <TextField label="Change-IP link (optional)" type="password" value={p.rotateUrl} onSave={(v) => set('rotateUrl', v)} debounceMs={0} />}
        {p.expiresAt > 0 && <Hint>Expiry from the provider: {fmtDate(p.expiresAt)}</Hint>}
        <ErrorText>{err}</ErrorText>
        <div class="actions">
          <button class="btn" onClick={onClose}>Cancel</button>
          <button class="btn primary" onClick={save}>Save</button>
        </div>
      </div>
    </div>
  )
}

/** API credentials (saved as you type): locations, balances and proxy import. */
function ApiGroup({ state, provider }: { state: UiState; provider: Provider }) {
  const a = state.accounts[provider] ?? emptyAccount(provider)
  const api = PROVIDER_INFO[provider].api
  const save = (k: 'apiToken' | 'apiToken2' | 'apiLogin' | 'apiPassword') => (v: string) =>
    void send({ type: 'patchAccount', provider, patch: { [k]: v.trim() } as Partial<Account> })
  return (
    <Group title="API access">
      <div class="form">
        {api.apiToken && <TextField label={api.apiToken} type="password" value={a.apiToken} onSave={save('apiToken')} />}
        {api.apiToken2 && <TextField label={api.apiToken2} type="password" value={a.apiToken2} onSave={save('apiToken2')} />}
        {api.dashboardLogin && (
          <>
            <TextField label="Dashboard login (email)" value={a.apiLogin} onSave={save('apiLogin')} />
            <TextField label="Dashboard password" type="password" value={a.apiPassword} onSave={save('apiPassword')} />
          </>
        )}
        <Hint>{PROVIDER_INFO[provider].hint} Saved automatically.</Hint>
      </div>
    </Group>
  )
}

// ---------- VPN ----------

function VpnPage({ state }: { state: UiState }) {
  const [number, setNumber] = useState(state.mullvad?.number ?? '')
  const [msg, setMsg] = useState('')
  const [err, setErr] = useState('')
  const [busy, setBusy] = useState(false)
  const [adding, setAdding] = useState<VpnProfile | null>(null)
  const [del, setDel] = useState<VpnProfile | null>(null)
  const [removeMv, setRemoveMv] = useState(false)
  const [signOutMv, setSignOutMv] = useState(false)
  const [notice, setNotice] = useState('')
  // Opening the page checks that this browser's device still exists on the account.
  useEffect(() => {
    if (!state.mullvad?.deviceId) return
    void send<boolean | null>({ type: 'mullvadVerify' }).then((ok) => {
      if (ok === false) setNotice('This device was removed from your Mullvad account (on mullvad.net or by another install). Log in to register a new one.')
    })
  }, [state.mullvad?.deviceId])
  const [latency, setLatency] = useState<Record<string, number | null> | undefined>()
  const run = async (f: () => Promise<unknown>) => {
    setErr(''); setMsg(''); setBusy(true)
    try { await f() } catch (e) { setErr((e as Error).message) } finally { setBusy(false) }
  }
  const importFile = async (f: File) => {
    const text = await f.text()
    setAdding({ id: randomId(8), name: f.name.replace(/\.conf$/i, ''), config: text })
  }
  return (
    <>
      <Group title="Chain">
        <div class="form">
          <VpnPicker state={state} latency={latency} />
          <Hint>Traffic goes Chrome → VPN → residential proxy, so the proxy provider sees the VPN's IP instead of yours. Needs the helper app.</Hint>
        </div>
      </Group>

      <Group title="Mullvad">
        <div class="form">
          <TextField label="Mullvad account number" value={number} onSave={setNumber} debounceMs={0} mono />
          <div class="actions">
            {state.mullvad && <button class="btn danger" disabled={busy} onClick={() => setRemoveMv(true)}>Remove account</button>}
            {state.mullvad?.deviceId && <button class="btn" disabled={busy} onClick={() => setSignOutMv(true)}>Sign out here</button>}
            <button class="btn primary" disabled={busy || !number.replace(/\D/g, '')} onClick={() => void run(async () => {
              await send({ type: 'setMullvad', number })
              const r = await send<{ expiry: string; deviceName: string }>({ type: 'mullvadLogin' })
              setNotice('')
              setMsg(`Logged in as device “${r.deviceName}”${r.expiry ? `, paid until ${r.expiry.slice(0, 10)}` : ''}`)
            })}>{state.mullvad?.deviceId ? 'Refresh' : 'Log in'}</button>
          </div>
          {state.mullvad?.deviceName && !msg && <Hint>This browser is the Mullvad device “{state.mullvad.deviceName}”{state.mullvad.expiry ? `, paid until ${state.mullvad.expiry.slice(0, 10)}` : ''}.</Hint>}
          {state.mullvad && !state.mullvad.deviceId && state.mullvad.signedOut && !notice && <p class="hint warn">Signed out in this browser. Log in to register it as a new device.</p>}
          {notice && <p class="hint warn">{notice}</p>}
          <Hint>Registers this browser as one of your account's 5 devices. Backups carry only the account number; each install registers its own key.</Hint>
          {msg && <p class="hint ok">{msg}</p>}
        </div>
        {(state.mullvad || /5 devices/.test(err)) && digits(number).length >= 10 && (
          <MullvadDevices number={digits(number)} thisDeviceId={state.mullvad?.deviceId ?? ''} startOpen={/5 devices/.test(err)} />
        )}
      </Group>

      <Group title="WireGuard profiles">
        {state.vpnProfiles.map((p) => {
          let ep = ''
          try { ep = wgEndpoint(parseWireGuard(placeholderKeys(p.config))) } catch (e) { ep = (e as Error).message }
          const ms = latency?.[`wg:${p.id}`]
          return (
            <Row title={p.name || 'WireGuard'} sub={ep}>
              {ms !== undefined && <span class="muted small">{ms === null ? '—' : `${ms} ms`}</span>}
              <button class="btn small" onClick={() => setAdding(p)}>Edit</button>
              <button class="btn small danger" onClick={() => setDel(p)}>Delete</button>
            </Row>
          )
        })}
        <div class="form">
          <div class="actions">
            <label class="btn">Import .conf file<input type="file" accept=".conf,text/plain" hidden onChange={(e) => {
              const f = (e.target as HTMLInputElement).files?.[0]
              if (f) void importFile(f)
            }} /></label>
            <button class="btn" onClick={() => setAdding({ id: randomId(8), name: '', config: '' })}>Paste WireGuard config</button>
          </div>
        </div>
      </Group>

      <Group title="Latency">
        <div class="form">
          <div class="actions">
            <button class="btn" disabled={busy || !state.helper.installed} onClick={() => void run(async () => setLatency(await send({ type: 'latency' })))}>Measure ping to all servers</button>
          </div>
          {!state.helper.installed && <Hint>Needs the helper app (browsers can't send ICMP).</Hint>}
          {latency && <Hint>The VPN list is now sorted by ping.</Hint>}
        </div>
      </Group>
      <ErrorText>{err}</ErrorText>

      {adding && <ProfileEditor profile={adding} onClose={() => setAdding(null)} />}
      {del && <Confirm title={`Delete ${del.name || 'profile'}?`} confirm="Delete" danger onCancel={() => setDel(null)}
        onConfirm={() => { void send({ type: 'deleteVpnProfile', id: del.id }); setDel(null) }} />}
      {signOutMv && <Confirm title="Sign out in this browser?" confirm="Sign out"
        text={`Forgets the Mullvad device “${state.mullvad?.deviceName ?? ''}” here. It stays on your account, so phone profiles or browsers sharing it keep working. Log in again to register this browser as a new device.`}
        onCancel={() => setSignOutMv(false)} onConfirm={() => { setSignOutMv(false); setMsg(''); void run(() => send({ type: 'mullvadSignOutHere' })) }} />}
      {removeMv && <Confirm title="Remove Mullvad account?" text="This browser is removed from your Mullvad devices. Other installs keep theirs." confirm="Remove" danger
        onCancel={() => setRemoveMv(false)} onConfirm={() => { setRemoveMv(false); void run(async () => { await send({ type: 'removeMullvad' }); setNumber('') }) }} />}
    </>
  )
}

const digits = (s: string) => s.replace(/[^0-9]/g, '')

/**
 * The account's devices: each install registers its own (every Android profile, every browser with the
 * extension). Others can be removed to free one of the 5 slots; that install registers again on its next connect.
 */
function MullvadDevices({ number, thisDeviceId, startOpen }: { number: string; thisDeviceId: string; startOpen?: boolean }) {
  const [open, setOpen] = useState(!!startOpen)
  const [devices, setDevices] = useState<MullvadDeviceInfo[] | null>(null)
  const [err, setErr] = useState('')
  const [removing, setRemoving] = useState<MullvadDeviceInfo | null>(null)
  const load = () => { setErr(''); send<MullvadDeviceInfo[]>({ type: 'mullvadDevices', number }).then(setDevices, (e: Error) => setErr(e.message)) }
  useEffect(() => { if (open && !devices) load() }, [open, number])
  return (
    <>
      <Row title={`Devices on this account${devices ? ` (${devices.length}/5)` : ''}`} sub={open ? undefined : 'See which installs use your 5 slots'} onClick={() => setOpen(!open)}>
        <span class="chev">{open ? '▴' : '▾'}</span>
      </Row>
      {open && !devices && !err && <div class="form"><Hint>Loading…</Hint></div>}
      {open && err && <div class="form"><ErrorText>{err}</ErrorText></div>}
      {open && devices?.map((d) => {
        const mine = d.id === thisDeviceId
        return (
          <Row title={<>{d.name || d.id.slice(0, 8)}{mine && <span class="chip v-clean" style="margin-left:8px">This browser</span>}</>}
            sub={d.created ? `Added ${d.created.slice(0, 10)}` : undefined}>
            {!mine && <button class="btn small danger" onClick={() => setRemoving(d)}>Remove</button>}
          </Row>
        )
      })}
      {removing && (
        <Confirm title={`Remove “${removing.name}”?`} confirm="Remove" danger onCancel={() => setRemoving(null)}
          text="Frees a slot on your Mullvad account. Installs using this device (phone profiles or browsers) are signed out; they can log in again as a new device."
          onConfirm={() => {
            const d = removing
            setRemoving(null)
            send({ type: 'removeMullvadDevice', id: d.id, number }).then(() => { setDevices(null); load() }, (e: Error) => setErr(e.message))
          }} />
      )}
    </>
  )
}

function ProfileEditor({ profile, onClose }: { profile: VpnProfile; onClose: () => void }) {
  const [name, setName] = useState(profile.name)
  const [config, setConfig] = useState(profile.config)
  const [err, setErr] = useState('')
  const save = () => {
    // Keys arrive masked (the worker puts the stored ones back): validate the rest.
    try { parseWireGuard(placeholderKeys(config)) } catch (e) { setErr((e as Error).message); return }
    void send({ type: 'saveVpnProfile', profile: { id: profile.id, name: name.trim() || 'WireGuard', config } }).then(onClose, (e: Error) => setErr(e.message))
  }
  return (
    <div class="modal-back" onClick={onClose}>
      <div class="modal wide" role="dialog" aria-modal="true" aria-label="WireGuard profile" onClick={(e) => e.stopPropagation()}>
        <h3>WireGuard profile</h3>
        <TextField label="Name (e.g. Proton NL)" value={name} onSave={setName} debounceMs={0} autoFocus />
        <TextField label="Config" value={config} onSave={setConfig} debounceMs={0} multiline mono placeholder="[Interface] … [Peer] …" />
        <ErrorText>{err}</ErrorText>
        <div class="actions">
          <button class="btn" onClick={onClose}>Cancel</button>
          <button class="btn primary" onClick={save}>Save</button>
        </div>
      </div>
    </div>
  )
}

// ---------- split ----------

function SplitPage({ s }: { s: AppSettings }) {
  const [site, setSite] = useState('')
  const [err, setErr] = useState('')
  const c = s.connection
  const setSites = (sites: string[]) => patch({ connection: { ...c, sites } })
  const add = () => {
    const n = normalizeSite(site)
    if (!n) { setErr('Enter a domain like example.com'); return }
    setErr('')
    setSite('')
    if (!c.sites.includes(n)) void setSites([...c.sites, n].sort())
  }
  return (
    <>
      <Group title="Which sites use the proxy">
        <div class="form">
          <Segmented label="Split mode" value={c.siteSplitMode} onChange={(m) => void patch({ connection: { ...c, siteSplitMode: m } })} options={[
            { value: 'ALL', label: 'All sites' }, { value: 'ONLY_SELECTED', label: 'Only these' }, { value: 'EXCEPT_SELECTED', label: 'All except these' },
          ]} />
          <Hint>
            {c.siteSplitMode === 'ALL' ? 'Every site goes through the proxy.'
              : c.siteSplitMode === 'ONLY_SELECTED' ? 'Only the sites below (and their subdomains) use the proxy; everything else connects directly with your real IP.'
                : 'The sites below (and their subdomains) connect directly with your real IP; everything else uses the proxy.'}
          </Hint>
        </div>
      </Group>
      {c.siteSplitMode !== 'ALL' && (
        <Group title="Sites">
          {c.sites.map((d) => <Row title={d}><button class="btn small" onClick={() => void setSites(c.sites.filter((x) => x !== d))}>Remove</button></Row>)}
          {c.sites.length === 0 && <Hint>No sites yet. With none, every site uses the proxy.</Hint>}
          <form class="form inline-form" onSubmit={(e) => { e.preventDefault(); add() }}>
            <input aria-label="Domain" placeholder="example.com" value={site} onInput={(e) => setSite((e.target as HTMLInputElement).value)} />
            <button class="btn" type="submit">Add</button>
          </form>
          <ErrorText>{err}</ErrorText>
        </Group>
      )}
      <Hint>Android's per-app split settings are kept in backups but don't apply in Chrome.</Hint>
    </>
  )
}

// ---------- protection ----------

function ProtectionPage({ state }: { state: UiState }) {
  const s = state.settings
  return (
    <>
      <Group title="Connection">
        <SwitchRow title="Kill switch" sub="While the proxy is down, block traffic instead of disconnecting." checked={s.killSwitch} onChange={(v) => void patch({ killSwitch: v })} />
        <SwitchRow title="Reconnect automatically" sub="Connect when Chrome starts if you didn't disconnect." checked={s.autoConnect} onChange={(v) => void patch({ autoConnect: v })} />
        <SwitchRow title="Bypass for local network" sub="Routers, printers, NAS and *.local names connect directly." checked={s.bypassLan} onChange={(v) => void patch({ bypassLan: v })} />
        <SwitchRow title="Block WebRTC leaks" sub="Stops WebRTC (video calls) from using UDP outside the proxy, which would reveal your real IP."
          checked={state.prefs.webRtcProtection} onChange={(v) => void send({ type: 'savePrefs', prefs: { webRtcProtection: v } })} />
        <div class="form">
          <NumberField label="Health check every" suffix="s" min={10} max={600} value={s.healthIntervalSec} onSave={(v) => void patch({ healthIntervalSec: v })} />
        </div>
      </Group>
      <Group title="IP check">
        <SwitchRow title="Check on connect" sub="Tabs get internet only after the exit IP passes the reputation check." checked={s.recheckOnConnect} onChange={(v) => void patch({ recheckOnConnect: v })} />
        <SwitchRow title="Auto-rotate bad IPs" checked={s.autoRotate} onChange={(v) => void patch({ autoRotate: v })}
          sub="Residential: new sticky sessions until the IP is acceptable. ISP: tries each of your other ISP proxies once. Mobile: the change-IP link. Never for types under Keep IP." />
        <div class="form">
          <span class="field-label">Accept an IP only if it is</span>
          <Segmented label="Accept threshold" value={s.rotateThreshold === 'BAD' ? 'BAD' : 'SUSPICIOUS'} onChange={(v) => void patch({ rotateThreshold: v })}
            options={[{ value: 'SUSPICIOUS', label: 'Clean' }, { value: 'BAD', label: 'Not bad' }]} />
          <Hint>ISP IPs are often listed as hosting / datacenter (suspicious). To use them anyway, choose Not bad.</Hint>
        </div>
      </Group>
      <Group title="Keep IP">
        {PROXY_TYPES.map((t) => (
          <SwitchRow title={PROXY_TYPE_LABEL[t]} checked={s.keepIp.includes(t)}
            sub={t === 'ISP' ? 'A paid static IP: never changed on its own.' : t === 'MOBILE' ? "Don't call the change-IP link or switch modems on its own." : "Don't switch sessions on its own, even when the exit stops answering."}
            onChange={(v) => void patch({ keepIp: PROXY_TYPES.filter((x) => (x === t ? v : s.keepIp.includes(x))) })} />
        ))}
        <div class="form">
          <Hint>With Keep IP, a bad IP blocks traffic until you act, and New IP or picking another IP asks twice.</Hint>
        </div>
      </Group>
      <Group title="Balance alerts">
        <SwitchRow title="Warn when running low" sub="A notification when traffic or time runs low, once each time (again after you top up)." checked={s.balanceAlerts}
          onChange={(v) => void patch({ balanceAlerts: v })} />
        {s.balanceAlerts && (
          <div class="form">
            <div class="two even">
              <NumberField label="Traffic left below" suffix="MB" min={0} max={1_000_000} value={s.lowTrafficMb} onSave={(v) => void patch({ lowTrafficMb: v })} />
              <NumberField label="Expiring within" suffix="days" min={0} max={90} value={s.lowDays} onSave={(v) => void patch({ lowDays: v })} />
            </div>
            <Hint>Needs the provider's API credentials (Settings → Providers). Checked about hourly.</Hint>
          </div>
        )}
      </Group>
      <Hint>Chrome removes an extension's proxy when the extension is turned off or removed; traffic then goes direct.</Hint>
    </>
  )
}

// ---------- reputation ----------

function ReputationPage({ keys }: { keys: ApiKeys }) {
  const save = (k: keyof ApiKeys) => (v: string) => void send({ type: 'saveApiKeys', keys: { ...keys, [k]: v } })
  return (
    <Group title="API keys">
      <div class="form">
        <Hint>ipapi.is, proxycheck.io, ip-api.com and DNS blacklists work without keys. Keys raise limits and add AbuseIPDB, IPQualityScore and Scamalytics.</Hint>
        <TextField label="AbuseIPDB" type="password" value={keys.abuseIpDb} onSave={save('abuseIpDb')} />
        <TextField label="IPQualityScore" type="password" value={keys.ipqs} onSave={save('ipqs')} />
        <TextField label="proxycheck.io" type="password" value={keys.proxycheck} onSave={save('proxycheck')} />
        <TextField label="ipapi.is" type="password" value={keys.ipapiIs} onSave={save('ipapiIs')} />
        <TextField label="Scamalytics username" value={keys.scamalyticsUser} onSave={save('scamalyticsUser')} />
        <TextField label="Scamalytics key" type="password" value={keys.scamalyticsKey} onSave={save('scamalyticsKey')} />
        <TextField label="Scamalytics API host" value={keys.scamalyticsHost} onSave={save('scamalyticsHost')} />
        <Hint>The host from the API URL in your Scamalytics dashboard (e.g. api12.scamalytics.com); pasting the whole URL works.</Hint>
        <Hint>Saved automatically. While connected, the IP is re-checked with the new keys.</Hint>
      </div>
    </Group>
  )
}

// ---------- backup ----------

function BackupPage({ state }: { state: UiState }) {
  const [mode, setMode] = useState<'idle' | 'export' | 'import'>('idle')
  return (
    <>
      <Group title="Backup & transfer">
        <div class="form">
          <Hint>Move accounts, settings, API keys and VPN profiles between this browser, other browsers and the ResProxy Android app. The file is encrypted with a passphrase you choose.</Hint>
          <div class="actions">
            <button class="btn" onClick={() => setMode('import')}>Import</button>
            <button class="btn primary" onClick={() => setMode('export')}>Export</button>
          </div>
        </div>
      </Group>
      {state.secretsError && (
        <Group title="Saved accounts can't be read">
          <div class="form">
            <p class="hint warn">{state.secretsError}. If this stays after restarting the browser, the encryption key is gone: import a backup, or clear the saved accounts and add them again.</p>
            <div class="actions"><button class="btn danger" onClick={() => void send({ type: 'resetSecrets' })}>Clear saved accounts</button></div>
          </div>
        </Group>
      )}
      {mode === 'export' && <ExportBox deviceName={state.mullvad?.deviceName ?? ''} onClose={() => setMode('idle')} />}
      {mode === 'import' && <ImportBox onClose={() => setMode('idle')} />}
    </>
  )
}

function ExportBox({ onClose, deviceName }: { onClose: () => void; deviceName: string }) {
  const [share, setShare] = useState(false)
  const [p1, setP1] = useState('')
  const [p2, setP2] = useState('')
  const [err, setErr] = useState('')
  const [text, setText] = useState('')
  const [copied, setCopied] = useState(false)
  const go = async () => {
    setErr('')
    if (p1.length < 8) { setErr('Use a passphrase of at least 8 characters'); return }
    if (p1 !== p2) { setErr("The passphrases don't match"); return }
    try { setText(await send<string>({ type: 'exportBackup', passphrase: p1, shareMullvadDevice: share })) } catch (e) { setErr((e as Error).message) }
  }
  const download = () => {
    const url = URL.createObjectURL(new Blob([text + '\n'], { type: 'text/plain' }))
    const a = document.createElement('a')
    a.href = url
    a.download = `resproxy-backup-${new Date().toISOString().slice(0, 10)}.txt`
    a.click()
    setTimeout(() => URL.revokeObjectURL(url), 1000)
  }
  return (
    <Group title="Export backup">
      <div class="form">
        {!text ? (
          <>
            <Hint>Contains your proxy passwords and VPN keys. You'll need this passphrase to import it.</Hint>
            <label class="field"><span class="field-label">Passphrase</span><input type="password" value={p1} onInput={(e) => setP1((e.target as HTMLInputElement).value)} autoFocus /></label>
            <label class="field"><span class="field-label">Repeat passphrase</span><input type="password" value={p2} onInput={(e) => setP2((e.target as HTMLInputElement).value)}
              onKeyDown={(e) => { if (e.key === 'Enter') void go() }} /></label>
            {deviceName && (
              <>
                <label class="inline" style="justify-content:flex-start">
                  <input type="checkbox" checked={share} onChange={(e) => setShare((e.target as HTMLInputElement).checked)} />
                  Share Mullvad device “{deviceName}”
                </label>
                <Hint>{share
                  ? "The other side uses this device instead of taking another of your 5 Mullvad slots. Never connect both at the same time: they'd keep taking the VPN from each other."
                  : 'Off: the other side registers its own Mullvad device.'}</Hint>
              </>
            )}
            <ErrorText>{err}</ErrorText>
            <div class="actions"><button class="btn" onClick={onClose}>Cancel</button><button class="btn primary" onClick={() => void go()}>Create backup</button></div>
          </>
        ) : (
          <>
            <p class="hint ok">Backup ready. Save the file, or copy the text and paste it into the Android app's Import.</p>
            <div class="actions">
              <button class="btn" onClick={onClose}>Done</button>
              <button class="btn" onClick={() => { void navigator.clipboard.writeText(text).then(() => setCopied(true)) }}>{copied ? 'Copied' : 'Copy'}</button>
              <button class="btn primary" onClick={download}>Save file</button>
            </div>
          </>
        )}
      </div>
    </Group>
  )
}

function ImportBox({ onClose }: { onClose: () => void }) {
  const [text, setText] = useState('')
  const [pass, setPass] = useState('')
  const [preview, setPreview] = useState<BackupPreview | null>(null)
  const [err, setErr] = useState('')
  const [done, setDone] = useState(false)
  const unlock = async () => {
    setErr('')
    if (!text.trim().startsWith('resproxy-backup-v1:')) { setErr("This isn't a ResProxy backup. Choose the file the app exported, or paste its text."); return }
    try { setPreview(await send<BackupPreview>({ type: 'openBackup', text, passphrase: pass })) } catch (e) { setErr((e as Error).message) }
  }
  if (done) return <Group title="Import backup"><div class="form"><p class="hint ok">Imported. Your accounts and settings are ready.</p><div class="actions"><button class="btn primary" onClick={onClose}>Done</button></div></div></Group>
  return (
    <Group title="Import backup">
      <div class="form">
        <Hint>Choose the backup file, or paste backup text you copied.</Hint>
        <div class="actions">
          <label class="btn">Choose file<input type="file" accept=".txt,text/plain" hidden onChange={(e) => {
            const f = (e.target as HTMLInputElement).files?.[0]
            if (f) void f.text().then(setText)
          }} /></label>
        </div>
        <TextField label="Backup text" value={text} onSave={setText} debounceMs={0} multiline mono placeholder="resproxy-backup-v1:…" />
        <label class="field"><span class="field-label">Backup passphrase</span><input type="password" value={pass} onInput={(e) => setPass((e.target as HTMLInputElement).value)}
          onKeyDown={(e) => { if (e.key === 'Enter') void unlock() }} /></label>
        <ErrorText>{err}</ErrorText>
        <div class="actions"><button class="btn" onClick={onClose}>Cancel</button><button class="btn primary" disabled={!text || !pass} onClick={() => void unlock()}>Unlock</button></div>
      </div>
      {preview && (
        <Confirm title="Replace current setup?" confirm="Import" onCancel={() => setPreview(null)}
          text={<p>Backup from {preview.createdAt ? new Date(preview.createdAt).toLocaleString() : 'an unknown date'}: {preview.accounts} account(s), {preview.vpnProfiles} VPN profile(s){preview.mullvad ? (preview.mullvadDevice ? `, a Mullvad account sharing device “${preview.mullvadDevice}”` : ', a Mullvad account') : ''}. Your accounts, settings, API keys and VPN profiles here are replaced.</p>}
          onConfirm={() => { setPreview(null); void send({ type: 'importBackup', text, passphrase: pass }).then(() => setDone(true), (e: Error) => setErr(e.message)) }} />
      )}
    </Group>
  )
}

// ---------- usage ----------

function UsagePage({ state }: { state: UiState }) {
  const rows = PROVIDERS.filter((p) => state.usage[p])
  return (
    <Group title="Data usage">
      {rows.length === 0 && <div class="form"><Hint>No traffic yet.</Hint></div>}
      {rows.map((p) => {
        const u = state.usage[p]!
        return <Row title={PROVIDER_LABEL[p]} sub={`↓ ${formatBytes(u.rxBytes)} · ↑ ${formatBytes(u.txBytes)}`}><strong>{formatBytes(u.rxBytes + u.txBytes)}</strong></Row>
      })}
      <div class="form">
        <Hint>Measured in this browser. Exact with the helper app; without it, only response bodies are counted. Providers' billing may count protocol overhead differently.</Hint>
        {rows.length > 0 && <div class="actions"><button class="btn" onClick={() => void send({ type: 'resetUsage' })}>Reset</button></div>}
      </div>
    </Group>
  )
}

// ---------- advanced ----------

function AdvancedPage({ state }: { state: UiState }) {
  const s = state.settings
  const c = s.connection
  const preset = presetOf(s.provider)
  const gw = c.gateways[s.provider] ?? { host: '', port: 0 }
  const setGw = (g: { host: string; port: number }) => patch({ connection: { ...c, gateways: { ...c.gateways, [s.provider]: g } } })
  const acc = state.accounts[s.provider]
  const type = proxyTypeOf(s)
  const st = selectedProxy(s, acc)
  let preview: ReturnType<typeof buildEndpoint> | null = null
  if (acc && (type === 'RESIDENTIAL' || st)) preview = buildEndpoint(profileFrom(acc, s, s.sessionId || 'session1'))
  const protocolGroup = (
    <div class="form">
      <span class="field-label">Protocol</span>
      <Segmented label="Protocol" value={c.protocol} onChange={(v) => void patch({ connection: { ...c, protocol: v } })}
        options={[{ value: 'SOCKS5', label: 'SOCKS5' }, { value: 'HTTP', label: 'HTTP' }]} />
      {type === 'RESIDENTIAL' && c.protocol === 'SOCKS5' && !state.helper.installed && s.provider !== 'GENERIC' && (
        <Hint>Chrome can't log in to a SOCKS5 proxy by itself. Without the helper app, the extension uses {PROVIDER_LABEL[s.provider]}'s HTTP gateway with the same credentials.</Hint>
      )}
      {type !== 'RESIDENTIAL' && (
        <Hint>Used when the proxy offers it, otherwise the one it has. Without the helper app, Chrome uses the proxy's HTTP port (SOCKS5 with a password needs the helper).</Hint>
      )}
    </div>
  )
  if (type !== 'RESIDENTIAL') {
    return (
      <>
        <Group title={`Connection · ${PROVIDER_LABEL[s.provider]} · ${PROXY_TYPE_LABEL[type]}`}>
          {protocolGroup}
          <div class="form"><Hint>Host, ports and login come from the selected proxy (Settings → Providers); no sessions or targeting.</Hint></div>
        </Group>
        {preview && st && (
          <Group title="Connection details">
            <div class="form mono small">
              <div>{preview.protocol.toLowerCase()}://{preview.host}:{preview.port}</div>
              <div>user: {preview.username}</div>
              <div>pass: {preview.password ? '•'.repeat(Math.min(12, preview.password.length)) : ''}</div>
            </div>
          </Group>
        )}
      </>
    )
  }
  return (
    <>
      <Group title={`Connection · ${PROVIDER_LABEL[s.provider]}`}>
        {protocolGroup}
        <SwitchRow title="Sticky IP" sub="Keep the same exit IP for the session lifetime. Off: a new IP per connection." checked={c.sticky}
          onChange={(v) => void patch({ connection: { ...c, sticky: v } })} />
        <div class="form">
          {c.sticky && <NumberField label="Session lifetime" suffix="min" min={1} max={MAX_LIFETIME_MINUTES} value={c.lifetimeMinutes}
            onSave={(v) => void patch({ connection: { ...c, lifetimeMinutes: v } })} />}
          {c.sticky && <Hint>Max: IPRoyal 7 days (10080), Geonode 24 h (1440, applied automatically).</Hint>}
          <div class="two">
            <TextField label="Gateway host" placeholder={preset.defaultHost || 'proxy.example.com'} value={gw.host} onSave={(v) => void setGw({ ...gw, host: v.trim() })} />
            <NumberField label="Port" min={0} max={65535} value={gw.port} onSave={(v) => void setGw({ ...gw, port: v })} />
          </div>
          <Hint>Empty host / port 0 = {PROVIDER_LABEL[s.provider]} default ({preset.defaultHost || '—'}:{preset.defaultPort(c.protocol, c.sticky)}). Changes apply to a running connection automatically.</Hint>
        </div>
      </Group>
      {preview && (
        <Group title="Generated credentials">
          <div class="form mono small">
            <div>{preview.protocol.toLowerCase()}://{preview.host}:{preview.port}</div>
            <div>user: {preview.username}</div>
            <div>pass: {preview.password ? '•'.repeat(Math.min(12, preview.password.length)) + (preview.password.includes('_') ? preview.password.slice(preview.password.indexOf('_')) : '') : ''}</div>
          </div>
        </Group>
      )}
    </>
  )
}

// ---------- helper ----------

/** Diagnostic: talk to the helper from this page instead of the background worker. */
function PageProbe() {
  const [res, setRes] = useState('')
  const run = () => {
    setRes('Testing…')
    const t0 = performance.now()
    let done = false
    try {
      const port = chrome.runtime.connectNative('dev.resproxy.helper')
      port.onMessage.addListener((m: { version?: string }) => { done = true; setRes(`OK from this page: helper ${m.version} answered in ${Math.round(performance.now() - t0)} ms`); port.disconnect() })
      port.onDisconnect.addListener(() => { if (!done) setRes(`Failed from this page: ${chrome.runtime.lastError?.message ?? 'disconnected'}`) })
      port.postMessage({ id: 1, cmd: 'hello' })
    } catch (e) {
      setRes(`Failed from this page: ${(e as Error).message}`)
    }
  }
  return (
    <Row title="Test from this page" sub={res || 'Talks to the helper directly, without the background worker'}>
      <button class="btn small" onClick={run}>Test</button>
    </Row>
  )
}

/** The browser's native-messaging error, with what to do about it. */
function helperProblem(error?: string): string {
  if (!error) return 'Not installed (no details from the browser)'
  if (/host not found/i.test(error)) return `Not found (“${error}”). Run resproxy-helper install. Already did? Restart the browser: one that was running during the install may not see it.`
  if (/forbidden/i.test(error)) return `Not allowed for this extension (“${error}”). Run resproxy-helper install again.`
  if (/failed to start|exited/i.test(error)) return `The helper couldn't start (“${error}”). Check that the file exists and isn't blocked by antivirus.`
  return `Not working: ${error}`
}

function HelperPage({ state, helper, recheck }: { state: UiState; helper: HelperInfo | null; recheck: () => void }) {
  const release = 'https://github.com/alexamiryan/res_proxy/releases/latest'
  return (
    <>
      <Group title="Helper app">
        <Row title="Status" sub={helper === null ? 'Checking…' : helper.installed ? `Installed (${helper.version}, ${helper.platform})` : helperProblem(helper.error)}>
          <button class="btn small" onClick={recheck}>Check again</button>
        </Row>
        <PageProbe />
        <div class="form">
          <Hint>Chrome extensions can't run WireGuard, log in to SOCKS5 proxies or send pings. The small helper app adds that:</Hint>
          <ul class="hint">
            <li>VPN chaining (WireGuard profiles and Mullvad)</li>
            <li>SOCKS5 proxies with a password</li>
            <li>Exact data usage and speed, VPN ping and server latency</li>
            <li>New IP closes open connections right away</li>
          </ul>
          <Hint>Without it, IPRoyal, Geonode and HTTP proxies work directly.</Hint>
        </div>
      </Group>
      <Group title="Install">
        <div class="form">
          <ol class="hint">
            <li>Download <code>resproxy-helper</code> for your system from the <a href={release} target="_blank" rel="noreferrer">latest release</a>.</li>
            <li>Put it somewhere permanent and run it once with <code>install</code>:
              <pre>{'resproxy-helper.exe install     (Windows)\n./resproxy-helper install       (macOS / Linux)'}</pre>
            </li>
            <li>Click <b>Check again</b>. Uninstall with <code>resproxy-helper uninstall</code>.</li>
          </ol>
          <Hint>It registers itself for Chrome, Edge, Brave and Chromium, allowed only for this extension (ID <code>{state.extensionId}</code>).</Hint>
        </div>
      </Group>
      <Group>
        <SwitchRow title="Use the helper when installed" sub="Off: Chrome connects to the proxy directly (no VPN chaining)." checked={state.prefs.useHelper}
          onChange={(v) => void send({ type: 'savePrefs', prefs: { useHelper: v } })} />
      </Group>
    </>
  )
}

render(<Options />, document.getElementById('app')!)
