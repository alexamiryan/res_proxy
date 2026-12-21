// Pure-logic guards for the December 2026 audit fixes (A5, A6, D2, F4, F5, F6, G1, K9, L2, L5, L7, L8, B4) plus the
// shared vectors they come with (reputation.json, rules.json → normalize).
import { afterEach, describe, expect, it, vi } from 'vitest'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { buildPac, evalPac } from '../src/core/pac'
import {
  type SourceId, type SourceResult, CHECK_HOSTS, IP_ECHO, PROBE_URL, aggregate, failed, interpretDnsbl, parseEcho, sourceRequests,
} from '../src/core/reputation'
import { isIpRoyalRotate, parseProxyList } from '../src/core/providers'
import { chromeChainProblem, emptyAccount, emptyApiKeys, normSettings } from '../src/core/models'
import { normPayload, open, b64 } from '../src/core/backup'
import { normalizeMatch } from '../src/core/rules'
import {
  isMasked, mask, maskAccount, maskApiKeys, maskWgConfig, placeholderKeys, unmaskAccountFields, unmaskApiKeys, unmaskWgConfig,
} from '../src/core/mask'
import { parseWireGuard } from '../src/core/vpn'
import { gateRules } from '../src/background/browser'

const VEC = join(__dirname, '../../shared/test-vectors')
const vec = (f: string) => JSON.parse(readFileSync(join(VEC, f), 'utf8'))

describe('reputation (shared vector reputation.json)', () => {
  const v = vec('reputation.json')
  for (const c of v.verdict as { name: string; results: SourceResult[]; verdict: string }[]) {
    it(`verdict: ${c.name}`, () => {
      const results = c.results.map((r) => (r.ok ? r : { ...r, error: 'failed' }))
      expect(aggregate('203.0.113.7', results).verdict).toBe(c.verdict)
    })
  }
  for (const c of v.dnsbl as { name: string; source: SourceId; answers: string[] | null; control: string[] | null; result: string }[]) {
    it(`dnsbl: ${c.name}`, () => {
      const r = interpretDnsbl(c.source, c.answers, c.control)
      expect(!r.ok ? 'failed' : r.listed ? 'listed' : 'clean').toBe(c.result)
    })
  }
  for (const c of v.echo as { in: string; out: string | null }[]) {
    it(`echo: ${JSON.stringify(c.in)}`, () => expect(parseEcho(c.in)).toBe(c.out ?? ''))
  }

  it('one weak source answering (all risk sources failed) is UNKNOWN, not CLEAN', () => {
    const r = aggregate('203.0.113.7', [
      { source: 'IP_API', ok: true, proxy: false, datacenter: false },
      failed('IPAPI_IS', 'rate limited'), failed('PROXYCHECK', 'denied'),
      failed('DNSBL_SPAMHAUS', 'refused'), failed('DNSBL_SPAMCOP', 'x'), failed('DNSBL_BARRACUDA', 'x'), failed('DNSBL_UCEPROTECT', 'x'),
    ])
    expect(r.verdict).toBe('UNKNOWN')
  })
  it('parseEcho rejects non-IPs made of hex letters / dots and broken JSON', () => {
    expect(parseEcho('dead')).toBe('')
    expect(parseEcho('...')).toBe('')
    expect(parseEcho('{"ip":')).toBe('')
    expect(parseEcho('{"ip":"5.6.7.8"}')).toBe('5.6.7.8')
  })
})

describe('rules (shared vector rules.json → normalize)', () => {
  for (const c of vec('rules.json').normalize as { in: string; out: string | null }[]) {
    it(`normalizeMatch(${JSON.stringify(c.in)})`, () => expect(normalizeMatch(c.in)).toBe(c.out))
  }
  it('stored rules from a backup keep only valid, normalised entries', () => {
    const s = normSettings({ schema: 4, rules: [{ id: 'r', match: ['https://Example.com/login', 'bücher.de', '10.0.0.0/8', 'example.com'], target: 'BLOCK' }] })
    expect(s.rules[0].match).toEqual(['example.com', '10.0.0.0/8'])
  })
})

describe('PAC', () => {
  const keysAll = { ...emptyApiKeys(), abuseIpDb: 'a', ipqs: 'q', scamalyticsUser: 'u', scamalyticsKey: 'k', scamalyticsHost: 'api11.scamalytics.com' }
  const checkUrls = [...IP_ECHO, PROBE_URL, ...sourceRequests('203.0.113.7', keysAll).map((r) => r.url),
    'https://cloudflare-dns.com/dns-query?name=x', 'https://dns.google/resolve?name=x']

  it('ONLY_SELECTED: the extension\'s own probe / IP echo / reputation / DoH requests still use the proxy', () => {
    const pac = buildPac({ proxy: 'PROXY gw.example:12321', bypassLan: true, splitMode: 'ONLY_SELECTED', sites: ['example.com'], checkHosts: CHECK_HOSTS })
    expect(evalPac(pac, 'https://www.example.com/')).toBe('PROXY gw.example:12321')
    expect(evalPac(pac, 'https://other.example.org/')).toBe('DIRECT')
    for (const u of checkUrls) expect(evalPac(pac, u), u).toBe('PROXY gw.example:12321')
  })

  it('EXCEPT_SELECTED with echo hosts listed still checks through the proxy', () => {
    const pac = buildPac({ proxy: 'PROXY gw.example:12321', bypassLan: true, splitMode: 'EXCEPT_SELECTED', sites: ['ipify.org', 'ifconfig.me', 'icanhazip.com'], checkHosts: CHECK_HOSTS })
    for (const u of IP_ECHO) expect(evalPac(pac, u)).toBe('PROXY gw.example:12321')
  })

  it('only the bare fritz.box is LAN (.box is a public TLD)', () => {
    const pac = buildPac({ proxy: 'PROXY gw.example:12321', bypassLan: true, splitMode: 'ALL', sites: [] })
    expect(evalPac(pac, 'https://tracker.fritz.box/pixel.gif')).toBe('PROXY gw.example:12321')
    expect(evalPac(pac, 'http://fritz.box/')).toBe('DIRECT')
  })

  it('hostile site entries cannot inject into the script; odd hosts are proxied', () => {
    const pac = buildPac({ proxy: 'PROXY gw.example:1', bypassLan: true, splitMode: 'EXCEPT_SELECTED', sites: ['"];return "DIRECT";//', 'a.com"]', 'ok.com'] })
    expect(pac).toContain('var SITES = ["ok.com"];')
    for (const u of ['http://10.evil.com/', 'http://127.evil.com/', 'http://localhost.evil.com/', 'http://[::ffff:c0a8:101]/', 'http://192.168.1.1.evil.com/', 'wss://EXAMPLE.org./x']) {
      expect(evalPac(pac, u)).toBe('PROXY gw.example:1')
    }
  })
})

describe('gate rules (declarativeNetRequest)', () => {
  const types = ['main_frame', 'sub_frame', 'xmlhttprequest', 'websocket', 'script'] as chrome.declarativeNetRequest.ResourceType[]
  const rules = gateRules({ bypassLan: true, splitMode: 'EXCEPT_SELECTED', sites: ['direct.example'] }, 'chrome-extension://id/blocked.html', 'id', types)
  const allow = rules.filter((r) => r.action.type === 'allow')
  const lanMatch = (url: string) => allow.some((r) => r.condition.regexFilter && new RegExp(r.condition.regexFilter).test(url))

  it('LAN allow rules match whole LAN hosts only', () => {
    for (const u of ['https://10.evil.com/x', 'https://127.evil.com/x', 'https://192.168.evil.com/', 'https://172.16.evil.com/', 'https://localhost.evil.com/',
      'https://169.254.evil.com/', 'http://192.168.1.1.evil.com/', 'http://tracker.fritz.box/', 'http://[fd00::1].evil.com/', 'http://10.0.0.1.nip.io/']) {
      expect(lanMatch(u), u).toBe(false)
    }
    for (const u of ['http://10.0.0.1/', 'http://192.168.1.1:8080/admin', 'http://172.20.3.4', 'http://localhost:3000/x', 'http://127.0.0.1/', 'http://nas/',
      'http://printer.local/', 'http://router.home.arpa/', 'http://fritz.box/', 'http://[fd12:3456::1]/', 'http://[::1]:8080/', 'http://169.254.1.2/?q']) {
      expect(lanMatch(u), u).toBe(true)
    }
  })

  it('allow rules cover page loads (main_frame) too', () => {
    for (const r of allow) expect(r.condition.resourceTypes).toContain('main_frame')
  })

  it('the block rule covers requests without a tab (service workers); only this extension\'s own requests are allowed', () => {
    const block = rules.find((r) => r.action.type === 'block')!
    expect(block.condition.excludedTabIds).toBeUndefined()
    expect(block.condition.tabIds).toBeUndefined()
    const own = allow.find((r) => r.condition.initiatorDomains)!
    expect(own.condition.initiatorDomains).toEqual(['id'])
    expect(own.condition.tabIds).toEqual([-1])
    expect(own.priority).toBeGreaterThan(block.priority!)
  })

  it('every regex stays under the 2 KB DNR limit (a rough proxy: under 400 characters)', () => {
    for (const r of rules) if (r.condition.regexFilter) expect(r.condition.regexFilter.length).toBeLessThan(400)
  })
})

describe('blocked.html continue URL', () => {
  afterEach(() => { vi.unstubAllGlobals(); vi.resetModules() })
  const load = async (hash: string, phase = 'CONNECTED', blockedAtLoad = true) => {
    const replace = vi.fn()
    const el = { textContent: '', querySelector: () => null, appendChild: vi.fn() }
    let status = { phase, trafficBlocked: blockedAtLoad, checking: false, rotationAttempt: 0 }
    let listener: ((c: any, area: string) => void) | undefined
    vi.stubGlobal('location', { hash, replace })
    vi.stubGlobal('document', { getElementById: () => el, title: '', createElement: () => ({}) })
    vi.stubGlobal('chrome', { storage: {
      session: { get: async () => ({ runtime: { status } }) },
      onChanged: { addListener: (l: typeof listener) => { listener = l } },
    } })
    vi.stubGlobal('setInterval', () => 0)
    await import('../src/ui/blocked')
    await new Promise((r) => setTimeout(r, 5))
    const open = () => { status = { ...status, trafficBlocked: false }; listener?.({ runtime: { newValue: { status } } }, 'session') }
    return { replace, open, el }
  }
  it('keeps the target exactly as requested (encoded query values, fragment)', async () => {
    const original = 'https://login.example/authorize?redirect_uri=https%3A%2F%2Fapp.example%2Fcb%3Fa%3D1%26b%3D2&state=x%23y#frag'
    const { replace, open } = await load('#' + original)
    expect(replace).not.toHaveBeenCalled()
    open()
    expect(replace).toHaveBeenCalledTimes(1)
    expect(replace.mock.calls[0][0]).toBe(original)
  })
  it('a URL with a bare % loads and continues', async () => {
    const { replace, open } = await load('#https://shop.example/search?q=100%')
    open()
    expect(replace).toHaveBeenCalledWith('https://shop.example/search?q=100%')
  })
  it('never redirects on its own when it was opened while the gate was open (a site linking to it)', async () => {
    const { replace, el } = await load('#https://evil.example/', 'DISCONNECTED', false)
    expect(replace).not.toHaveBeenCalled()
    expect(el.appendChild).toHaveBeenCalled() // a link the user can click instead
  })
  it('javascript: and extension URLs are not followed', async () => {
    const a = await load('#javascript:alert(1)'); a.open()
    expect(a.replace).not.toHaveBeenCalled()
    vi.resetModules()
    const b = await load('#chrome-extension://id/options.html'); b.open()
    expect(b.replace).not.toHaveBeenCalled()
  })
})

describe('providers', () => {
  it('the IPRoyal API token goes only to https://apid.iproyal.com/v1/reseller/orders/4g/rotate-ip/…', () => {
    expect(isIpRoyalRotate('https://apid.iproyal.com/v1/reseller/orders/4g/rotate-ip/abc')).toBe(true)
    expect(isIpRoyalRotate('https://evil.example/apid.iproyal.com/v1/reseller/orders/4g/rotate-ip/abc')).toBe(false)
    expect(isIpRoyalRotate('http://evil.example/?x=apid.iproyal.com/v1/reseller/orders/4g/rotate-ip/')).toBe(false)
    expect(isIpRoyalRotate('http://apid.iproyal.com/v1/reseller/orders/4g/rotate-ip/abc')).toBe(false)
    expect(isIpRoyalRotate('https://apid.iproyal.com.evil.example/v1/reseller/orders/4g/rotate-ip/abc')).toBe(false)
    expect(isIpRoyalRotate('https://x@apid.iproyal.com/v1/reseller/orders/4g/rotate-ip/abc')).toBe(false)
    expect(isIpRoyalRotate('https://apid.iproyal.com/v1/other')).toBe(false)
  })
  it('a % in a URL-form password no longer aborts the paste', () => {
    const list = parseProxyList('1.2.3.4:8080:u:p\nhttp://user:pa%ss@5.6.7.8:8080', 'IPROYAL', 'ISP')
    expect(list.map((p) => [p.host, p.password])).toEqual([['1.2.3.4', 'p'], ['5.6.7.8', 'pa%ss']])
  })
  it('IPv6 literals, passwords with @ and user:pass:host:port are read', () => {
    expect(parseProxyList('[2001:db8::1]:8080:u:p', 'IPROYAL', 'ISP')[0]).toMatchObject({ host: '2001:db8::1', httpPort: 8080, username: 'u', password: 'p' })
    expect(parseProxyList('http://u:p@[2001:db8::1]:8080', 'IPROYAL', 'ISP')[0]).toMatchObject({ host: '2001:db8::1', username: 'u', password: 'p' })
    expect(parseProxyList('u:p@ss@1.2.3.4:8080', 'IPROYAL', 'ISP')[0]).toMatchObject({ host: '1.2.3.4', username: 'u', password: 'p@ss' })
    expect(parseProxyList('alice:12345:1.2.3.4:8080', 'GEONODE', 'ISP')[0]).toMatchObject({ host: '1.2.3.4', httpPort: 8080, username: 'alice', password: '12345' })
    expect(parseProxyList('gw.example.com:8080:alice:12345', 'GEONODE', 'ISP')[0]).toMatchObject({ host: 'gw.example.com', username: 'alice', password: '12345' })
  })
})

describe('chains', () => {
  it('an active chain [EXIT, PROXY] is reported as one Chrome can\'t build', () => {
    const s = normSettings({ schema: 4, activeChain: 'c', chains: [{ id: 'c', name: 'home exit', hops: [{ kind: 'EXIT', exitNode: 'n1' }, { kind: 'PROXY', provider: 'GEONODE' }] }] })
    expect(chromeChainProblem(s)).toMatch(/exit node/)
    expect(chromeChainProblem(normSettings({ schema: 4, activeChain: 'd', chains: [{ id: 'd', name: 'direct', hops: [] }] }))).toMatch(/direct/)
    expect(chromeChainProblem(normSettings({ schema: 4, activeChain: 'v', chains: [{ id: 'v', name: 'vpn', hops: [{ kind: 'VPN', vpn: 'mullvad:se' }] }] }))).toMatch(/no proxy/)
    expect(chromeChainProblem(normSettings({ schema: 4, activeChain: 'p', chains: [{ id: 'p', name: 'p', hops: [{ kind: 'VPN', vpn: 'mullvad:se' }, { kind: 'PROXY' }] }] }))).toBeNull()
    expect(chromeChainProblem(normSettings({}))).toBeNull()
  })
})

describe('backup', () => {
  const env = (iter: unknown) => 'resproxy-backup-v1:' + b64(new TextEncoder().encode(JSON.stringify({ kdf: 'pbkdf2-sha256', iter, salt: 'AAAA', iv: 'AAAAAAAAAAAAAAAA', data: 'AAAA' })))
  it('refuses an iteration count above 1,000,000 (or below 1) before deriving', async () => {
    const t = Date.now()
    await expect(open(env(2_000_000_000), 'x')).rejects.toThrow("This backup uses settings this app doesn't support")
    await expect(open(env(-5), 'x')).rejects.toThrow("doesn't support")
    await expect(open(env(1.5), 'x')).rejects.toThrow("doesn't support")
    expect(Date.now() - t).toBeLessThan(500)
  })
  it('__proto__ keys in settings / backups do not pollute Object.prototype', () => {
    const evil = JSON.parse('{"__proto__":{"polluted":1},"sessions":{"__proto__":{"id":"x","polluted":1}},"connection":{"__proto__":{"polluted":1},"gateways":{"__proto__":{"host":"h","port":1}}},"savedLocations":{"__proto__":{}}}')
    const s = normSettings(evil)
    normPayload(JSON.parse('{"__proto__":{"polluted":1},"settings":{"__proto__":{"polluted":1}},"accounts":[{"__proto__":{"polluted":1},"provider":"IPROYAL"}]}'))
    expect(({} as any).polluted).toBeUndefined()
    expect((s as any).polluted).toBeUndefined()
    expect(Object.keys(s.connection.gateways)).toEqual([])
  })
})

describe('secrets shown to pages are masked', () => {
  const KEY = 'yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk='
  const PSK = 'FpCyhws9cxwWoV4xELtfJvjJN+zQVRPISllRWgeopVE='
  const cfg = `[Interface]\nPrivateKey = ${KEY}\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=\nPresharedKey = ${PSK}\nEndpoint = 192.0.2.1:51820\n`

  it('accounts and API keys: placeholders, and saving them back keeps the stored values', () => {
    const a = { ...emptyAccount('IPROYAL'), username: 'u', password: 'secret', apiToken: 't1', apiToken2: '', proxies: [{ ...emptyAccount('IPROYAL').proxies[0] ?? {}, id: 'p1', type: 'MOBILE', name: '', host: 'h', httpPort: 1, socksPort: 0, username: 'x', password: 'pp', country: '', rotateUrl: 'https://k', expiresAt: 0, remoteId: '' } as never] }
    const m = maskAccount(a)
    expect(JSON.stringify(m)).not.toMatch(/secret|"t1"|"pp"|https:\/\/k/)
    expect(m.username).toBe('u')
    expect(m.apiToken2).toBe('')
    expect(isMasked(m.password)).toBe(true)
    expect(unmaskAccountFields(m, a)).toEqual(a)
    expect(unmaskAccountFields({ password: 'new' }, a)).toEqual({ password: 'new' })
    const k = { ...emptyApiKeys(), abuseIpDb: 'abuse', scamalyticsUser: 'me' }
    expect(maskApiKeys(k).scamalyticsUser).toBe('me')
    expect(maskApiKeys(k).abuseIpDb).not.toBe('abuse')
    expect(unmaskApiKeys(maskApiKeys(k), k)).toEqual(k)
    expect(mask('a')).not.toBe(mask('b'))
  })

  it('WireGuard configs: keys masked, the rest readable, an edited config gets the keys back', () => {
    const m = maskWgConfig(cfg)
    expect(m).not.toContain(KEY)
    expect(m).not.toContain(PSK)
    expect(parseWireGuard(placeholderKeys(m)).peers[0].endpointHost).toBe('192.0.2.1')
    const edited = m.replace('192.0.2.1', '192.0.2.2')
    expect(unmaskWgConfig(edited, cfg)).toBe(cfg.replace('192.0.2.1', '192.0.2.2'))
  })
})
