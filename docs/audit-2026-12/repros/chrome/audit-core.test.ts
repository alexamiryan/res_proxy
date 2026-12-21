// Audit repro tests (pure logic). Run: npx vitest run test/audit-core.test.ts
import { afterEach, describe, expect, it, vi } from 'vitest'
import { buildPac, evalPac } from '../src/core/pac'
import { IP_ECHO, PROBE_URL, aggregate, failed, parseEcho, sourceRequests } from '../src/core/reputation'
import { isIpRoyalRotate, parseProxyList } from '../src/core/providers'
import { emptyApiKeys, normSettings } from '../src/core/models'
import { normPayload } from '../src/core/backup'

describe('PAC', () => {
  it('ONLY_SELECTED: the extension\'s own probe / IP echo / reputation requests go DIRECT (real IP gets checked)', () => {
    const pac = buildPac({ proxy: 'PROXY gw.example:12321', bypassLan: true, splitMode: 'ONLY_SELECTED', sites: ['example.com'] })
    expect(evalPac(pac, 'https://www.example.com/')).toBe('PROXY gw.example:12321')
    for (const u of IP_ECHO) expect(evalPac(pac, u)).toBe('DIRECT')
    expect(evalPac(pac, PROBE_URL)).toBe('DIRECT')
    for (const r of sourceRequests('203.0.113.7', emptyApiKeys())) expect(evalPac(pac, r.url)).toBe('DIRECT')
  })

  it('EXCEPT_SELECTED with an echo host listed does the same', () => {
    const pac = buildPac({ proxy: 'PROXY gw.example:12321', bypassLan: true, splitMode: 'EXCEPT_SELECTED', sites: ['ipify.org', 'ifconfig.me', 'icanhazip.com'] })
    for (const u of IP_ECHO) expect(evalPac(pac, u)).toBe('DIRECT')
  })

  it('fritz.box (a registrable public domain) and its subdomains bypass the proxy with LAN bypass on', () => {
    const pac = buildPac({ proxy: 'PROXY gw.example:12321', bypassLan: true, splitMode: 'ALL', sites: [] })
    expect(evalPac(pac, 'https://tracker.fritz.box/pixel.gif')).toBe('DIRECT')
  })

  it('sound: hostile site entries cannot inject into the script; odd hosts are proxied', () => {
    const pac = buildPac({ proxy: 'PROXY gw.example:1', bypassLan: true, splitMode: 'EXCEPT_SELECTED', sites: ['"];return "DIRECT";//', 'a.com"]', 'ok.com'] })
    expect(pac).toContain('var SITES = ["ok.com"];')
    for (const u of ['http://10.evil.com/', 'http://127.evil.com/', 'http://localhost.evil.com/', 'http://[::ffff:c0a8:101]/', 'http://192.168.1.1.evil.com/', 'wss://EXAMPLE.org./x']) {
      expect(evalPac(pac, u)).toBe('PROXY gw.example:1')
    }
  })
})

describe('gate rules (declarativeNetRequest)', () => {
  afterEach(() => vi.unstubAllGlobals())
  it('LAN allow rules are prefix matches on the URL (10.evil.com is "LAN") and none of the allow rules covers main_frame', async () => {
    let rules: any[] = []
    vi.stubGlobal('chrome', {
      runtime: { getURL: (p: string) => `chrome-extension://id/${p}` },
      tabs: { TAB_ID_NONE: -1 },
      declarativeNetRequest: {
        ResourceType: { MAIN_FRAME: 'main_frame', SUB_FRAME: 'sub_frame', XHR: 'xmlhttprequest', WS: 'websocket' },
        updateSessionRules: async (o: any) => { rules = o.addRules },
      },
    })
    const { closeGate } = await import('../src/background/browser')
    await closeGate({ bypassLan: true, splitMode: 'EXCEPT_SELECTED', sites: ['direct.example'] })
    const allow = rules.filter((r) => r.action.type === 'allow')
    const matches = (url: string) => allow.some((r) => r.condition.regexFilter && new RegExp(r.condition.regexFilter).test(url))
    // Public hosts that the PAC sends through the proxy, but the closed gate lets through:
    for (const u of ['https://10.evil.com/x', 'https://127.evil.com/x', 'https://192.168.evil.com/', 'https://172.16.evil.com/', 'https://localhost.evil.com/', 'https://169.254.evil.com/']) {
      expect(matches(u), u).toBe(true)
    }
    // DNR: a rule without resourceTypes / excludedResourceTypes matches every type EXCEPT main_frame.
    for (const r of allow) {
      expect(r.condition.resourceTypes).toBeUndefined()
      expect(r.condition.excludedResourceTypes).toBeUndefined()
    }
    // …while the redirect rule covers every http(s) main_frame, LAN and excluded sites included.
    const redirect = rules.find((r) => r.action.type === 'redirect')
    expect(redirect.condition.resourceTypes).toEqual(['main_frame'])
    expect(new RegExp(redirect.condition.regexFilter).test('http://192.168.1.1/')).toBe(true)
    expect(redirect.condition.requestDomains).toBeUndefined()
    // The block rule exempts everything without a tab (page service workers, other extensions), not just our worker.
    const block = rules.find((r) => r.action.type === 'block')
    expect(block.condition.excludedTabIds).toEqual([-1])
    expect(block.condition.initiatorDomains).toBeUndefined()
  })
})

describe('blocked.html continue URL', () => {
  afterEach(() => { vi.unstubAllGlobals(); vi.resetModules() })
  const load = async (hash: string) => {
    const replace = vi.fn()
    const el = { textContent: '' }
    vi.stubGlobal('location', { hash, replace })
    vi.stubGlobal('document', { getElementById: () => el, title: '' })
    vi.stubGlobal('chrome', { storage: {
      session: { get: async () => ({ runtime: { status: { phase: 'CONNECTED', trafficBlocked: false, checking: false, rotationAttempt: 0 } } }) },
      onChanged: { addListener: () => undefined },
    } })
    vi.stubGlobal('setInterval', () => 0)
    await import('../src/ui/blocked')
    await new Promise((r) => setTimeout(r, 5))
    return replace
  }
  it('percent-decodes the target: encoded query values are rewritten', async () => {
    const original = 'https://login.example/authorize?redirect_uri=https%3A%2F%2Fapp.example%2Fcb%3Fa%3D1%26b%3D2&state=x%23y'
    const replace = await load('#' + original)
    expect(replace).toHaveBeenCalledTimes(1)
    expect(replace.mock.calls[0][0]).not.toBe(original)
    expect(replace.mock.calls[0][0]).toBe('https://login.example/authorize?redirect_uri=https://app.example/cb?a=1&b=2&state=x#y')
  })
  it('a URL with a bare % throws, so the waiting page never continues', async () => {
    await expect(load('#https://shop.example/search?q=100%')).rejects.toThrow(URIError)
  })
  it('sound: javascript: and extension URLs are not followed', async () => {
    expect(await load('#javascript:alert(1)')).not.toHaveBeenCalled()
    vi.resetModules()
    expect(await load('#chrome-extension://id/options.html')).not.toHaveBeenCalled()
  })
})

describe('providers', () => {
  it('isIpRoyalRotate is a substring test: any host gets the IPRoyal main API token', () => {
    expect(isIpRoyalRotate('https://evil.example/apid.iproyal.com/v1/reseller/orders/4g/rotate-ip/abc')).toBe(true)
    expect(isIpRoyalRotate('http://evil.example/?x=apid.iproyal.com/v1/reseller/orders/4g/rotate-ip/')).toBe(true)
    // …and such a link is accepted from a pasted list for any provider's mobile proxy
    const [p] = parseProxyList('1.2.3.4:8080:u:p https://evil.example/apid.iproyal.com/v1/reseller/orders/4g/rotate-ip/abc', 'MOBILEPROXY', 'MOBILE')
    expect(isIpRoyalRotate(p.rotateUrl)).toBe(true)
  })
  it('one line with a % in a URL-form password aborts the whole paste', () => {
    expect(() => parseProxyList('1.2.3.4:8080:u:p\nhttp://user:pa%ss@5.6.7.8:8080', 'IPROYAL', 'ISP')).toThrow(URIError)
  })
  it('IPv6 literals and passwords containing @ are silently skipped; user:pass:host:port is misread when the password is numeric', () => {
    expect(parseProxyList('[2001:db8::1]:8080:u:p', 'IPROYAL', 'ISP')).toEqual([])
    expect(parseProxyList('http://u:p@[2001:db8::1]:8080', 'IPROYAL', 'ISP')).toEqual([])
    expect(parseProxyList('u:p@ss@1.2.3.4:8080', 'IPROYAL', 'ISP')).toEqual([])
    const [p] = parseProxyList('alice:12345:1.2.3.4:8080', 'GEONODE', 'ISP')
    expect([p.host, p.httpPort, p.username, p.password]).toEqual(['alice', 12345, '1.2.3.4', '8080'])
  })
})

describe('reputation', () => {
  it('one weak source answering is enough for CLEAN (all abuse sources failed)', () => {
    const r = aggregate('203.0.113.7', [
      { source: 'IP_API', ok: true, proxy: false, datacenter: false },
      failed('IPAPI_IS', 'rate limited'), failed('PROXYCHECK', 'denied'),
      failed('DNSBL_SPAMHAUS', 'Query refused by blacklist (resolver blocked)'), failed('DNSBL_SPAMCOP', 'x'), failed('DNSBL_BARRACUDA', 'x'), failed('DNSBL_UCEPROTECT', 'x'),
    ])
    expect(r.verdict).toBe('CLEAN')
  })
  it('parseEcho accepts non-IPs made of hex letters / dots', () => {
    expect(parseEcho('dead')).toBe('dead')
    expect(parseEcho('...')).toBe('...')
  })
})

describe('chains', () => {
  it('an imported active chain [EXIT, PROXY] becomes a plain proxy connection (nothing in background/ reads chains)', () => {
    const s = normSettings({ schema: 4, activeChain: 'c', chains: [{ id: 'c', name: 'home exit', hops: [{ kind: 'EXIT', exitNode: 'n1' }, { kind: 'PROXY', provider: 'GEONODE' }] }] })
    expect(s.chains[0].hops.map((h) => h.kind)).toEqual(['EXIT', 'PROXY'])
    expect([s.provider, s.chainEnabled, s.vpnExit]).toEqual(['GEONODE', false, ''])
  })
})

describe('sound: hostile JSON', () => {
  it('__proto__ keys in settings / backups do not pollute Object.prototype', () => {
    const evil = JSON.parse('{"__proto__":{"polluted":1},"sessions":{"__proto__":{"id":"x","polluted":1}},"connection":{"__proto__":{"polluted":1},"gateways":{"__proto__":{"host":"h","port":1}}},"savedLocations":{"__proto__":{}}}')
    const s = normSettings(evil)
    normPayload(JSON.parse('{"__proto__":{"polluted":1},"settings":{"__proto__":{"polluted":1}},"accounts":[{"__proto__":{"polluted":1},"provider":"IPROYAL"}]}'))
    expect(({} as any).polluted).toBeUndefined()
    expect((s as any).polluted).toBeUndefined()
    expect(Object.keys(s.connection.gateways)).toEqual([])
  })
})
