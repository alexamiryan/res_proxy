// Secrets shown to the extension's pages are masked: the worker sends a placeholder instead of each password, API key
// and WireGuard key, and puts the stored value back when a page saves the placeholder unchanged. Pages can show
// whether a secret is set and replace it, never read it.

import type { Account, ApiKeys, StaticProxy, VpnProfile } from './models'

const DOTS = '••••••••'

/** Short fingerprint, so the placeholder changes when the secret does (pages re-run what depends on it). */
function fingerprint(v: string): string {
  let h = 0x811c9dc5
  for (let i = 0; i < v.length; i++) h = Math.imul(h ^ v.charCodeAt(i), 0x01000193)
  return ((h >>> 0) & 0xffff).toString(16).padStart(4, '0')
}

/** '' stays '' (not set); anything else becomes the placeholder. */
export const mask = (v: string): string => (v ? `${DOTS}${fingerprint(v)}` : '')

export const isMasked = (v: string): boolean => v.startsWith(DOTS)

/** A value from a page: the placeholder of [stored] means "unchanged". */
export const unmask = (incoming: string, stored: string): string => (incoming && incoming === mask(stored) ? stored : incoming)

const ACCOUNT_SECRETS = ['password', 'apiToken', 'apiToken2', 'apiPassword'] as const
const PROXY_SECRETS = ['password', 'rotateUrl'] as const
export const API_KEY_SECRETS = ['abuseIpDb', 'ipqs', 'proxycheck', 'ipapiIs', 'scamalyticsKey'] as const

export const maskProxy = (p: StaticProxy): StaticProxy => ({ ...p, password: mask(p.password), rotateUrl: mask(p.rotateUrl) })

export function unmaskProxy(p: StaticProxy, stored: StaticProxy | undefined): StaticProxy {
  if (!stored) return p
  const out = { ...p }
  for (const k of PROXY_SECRETS) out[k] = unmask(p[k], stored[k])
  return out
}

export function maskAccount(a: Account): Account {
  const out = { ...a, proxies: a.proxies.map(maskProxy) }
  for (const k of ACCOUNT_SECRETS) out[k] = mask(a[k])
  return out
}

/** Fields of an account update from a page, placeholders replaced by the stored values. */
export function unmaskAccountFields<T extends Partial<Account>>(patch: T, stored: Account | undefined): T {
  if (!stored) return patch
  const out = { ...patch }
  for (const k of ACCOUNT_SECRETS) if (typeof out[k] === 'string') (out as Partial<Account>)[k] = unmask(out[k] as string, stored[k])
  if (Array.isArray(out.proxies)) out.proxies = out.proxies.map((p) => unmaskProxy(p, stored.proxies.find((x) => x.id === p.id)))
  return out
}

export function maskApiKeys(k: ApiKeys): ApiKeys {
  const out = { ...k }
  for (const f of API_KEY_SECRETS) out[f] = mask(k[f])
  return out
}

export function unmaskApiKeys(k: ApiKeys, stored: ApiKeys): ApiKeys {
  const out = { ...k }
  for (const f of API_KEY_SECRETS) out[f] = unmask(k[f], stored[f])
  return out
}

const KEY_LINE = /^(\s*(?:PrivateKey|PresharedKey)\s*=\s*)(\S+)(.*)$/gim

/** A wg-quick config with its private and preshared keys masked (endpoint, addresses and public keys stay). */
export const maskWgConfig = (config: string): string => config.replace(KEY_LINE, (_m, a: string, v: string, b: string) => `${a}${mask(v)}${b}`)

/** Placeholders in an edited config → the stored profile's keys (matched by value, in any order). */
export function unmaskWgConfig(config: string, stored: string | undefined): string {
  if (!stored) return config
  const keys = [...stored.matchAll(KEY_LINE)].map((m) => m[2])
  return config.replace(KEY_LINE, (m, a: string, v: string, b: string) => {
    const real = keys.find((k) => mask(k) === v)
    return real ? `${a}${real}${b}` : m
  })
}

/** For validating a masked config in a page: placeholders → a well-formed dummy key. */
export const placeholderKeys = (config: string): string =>
  config.replace(KEY_LINE, (m, a: string, v: string, b: string) => (isMasked(v) ? `${a}${'A'.repeat(43)}=${b}` : m))

export const maskVpnProfile = (p: VpnProfile): VpnProfile => ({ ...p, config: maskWgConfig(p.config) })
