// Chrome plumbing: proxy settings, the traffic gate (declarativeNetRequest), WebRTC protection, badge.

import type { SplitMode } from '../core/models'
import { normalizeSite } from '../core/pac'

// ---------- proxy ----------

/** Regular windows, plus incognito ones when the extension is allowed there. */
async function scopes(): Promise<chrome.types.ChromeSettingScope[]> {
  const incognito = await chrome.extension.isAllowedIncognitoAccess().catch(() => false)
  return incognito ? ['regular', 'incognito_persistent'] : ['regular']
}

export async function applyPac(script: string) {
  for (const scope of await scopes()) {
    await chrome.proxy.settings.set({ value: { mode: 'pac_script', pacScript: { data: script, mandatory: true } }, scope })
  }
}

export async function clearProxy() {
  for (const scope of await scopes()) await chrome.proxy.settings.clear({ scope })
}

/** Incognito windows get none of the extension's settings (proxy, gate, WebRTC) unless it's allowed there. */
export async function incognitoAllowed(): Promise<boolean> {
  return chrome.extension.isAllowedIncognitoAccess().catch(() => false)
}

/** Whether another extension controls the proxy (then ours can't apply). */
export async function proxyControlledByOther(): Promise<boolean> {
  const d = await chrome.proxy.settings.get({ incognito: false })
  return d.levelOfControl === 'controlled_by_other_extensions' || d.levelOfControl === 'not_controllable'
}

// ---------- traffic gate ----------

/**
 * While closed, nothing gets network except this extension's own checks: page loads show blocked.html (which goes
 * on to the page once the gate opens) and every other request is blocked, also those without a tab (a site's
 * service worker, shared workers, prefetch). Only requests this extension makes itself pass (allow rule on its own
 * origin), like the Android app's ungated local proxy. LAN and split-excluded sites never use the proxy, so they
 * stay open (page loads included).
 */
const GATE_RULES = Array.from({ length: 20 }, (_, i) => i + 1)
const Q = String.raw`(\.[0-9]{1,3})`
const END = String.raw`(:[0-9]+)?([/?#]|$)`
// Whole hosts only (a LAN prefix like `10.` must not match `10.evil.com`). Several small patterns: DNR rejects a
// regex whose compiled form exceeds 2 KB (a strict 0–255 octet pattern already does).
export const LAN_REGEXES = [
  String.raw`^[a-z]+://(localhost|[^/?#:@]*\.localhost|fritz\.box)${END}`,
  String.raw`^[a-z]+://(127|10)${Q}{3}${END}`,
  String.raw`^[a-z]+://(192\.168|169\.254)${Q}{2}${END}`,
  String.raw`^[a-z]+://172\.(1[6-9]|2[0-9]|3[01])${Q}{2}${END}`,
  String.raw`^[a-z]+://\[((f[cd]|fe[89ab])[0-9a-f]{0,2}:[0-9a-f:.]*|::1)\]${END}`,
  String.raw`^[a-z]+://[^/?#.:@\[]+${END}`,
  String.raw`^[a-z]+://[^/?#:@\[]+\.(local|lan|home|home\.arpa|internal|localdomain)${END}`,
]

export interface GateScope { bypassLan: boolean; splitMode: SplitMode; sites: string[] }

type RT = chrome.declarativeNetRequest.ResourceType
type Action = chrome.declarativeNetRequest.RuleActionType

export function gateRules(scope: GateScope, blockedUrl: string, extensionId: string, allTypes: RT[]): chrome.declarativeNetRequest.Rule[] {
  const sites = [...new Set(scope.sites.map(normalizeSite).filter(Boolean))]
  const mode = sites.length === 0 ? 'ALL' : scope.splitMode
  const sub = allTypes.filter((t) => t !== 'main_frame')
  const onlySites = mode === 'ONLY_SELECTED' ? { requestDomains: sites } : {}
  const allow = (id: number, condition: chrome.declarativeNetRequest.RuleCondition): chrome.declarativeNetRequest.Rule =>
    ({ id, priority: 2, action: { type: 'allow' as Action }, condition: { resourceTypes: allTypes, ...condition } })
  const rules: chrome.declarativeNetRequest.Rule[] = [
    {
      id: 1, priority: 1,
      action: { type: 'redirect' as Action, redirect: { regexSubstitution: `${blockedUrl}#\\0` } },
      condition: { regexFilter: '^(https?|wss?)://.*$', resourceTypes: ['main_frame' as RT], ...onlySites },
    },
    // Every other request, with or without a tab.
    { id: 2, priority: 1, action: { type: 'block' as Action }, condition: { resourceTypes: sub, ...onlySites } },
    // This extension's own checks (probe, IP echo, reputation): not from a tab, made by this extension.
    { ...allow(9, { initiatorDomains: [extensionId], tabIds: [-1] }), priority: 3 },
  ]
  if (scope.bypassLan) LAN_REGEXES.forEach((regexFilter, i) => rules.push(allow(10 + i, { regexFilter })))
  if (mode === 'EXCEPT_SELECTED') rules.push(allow(8, { requestDomains: sites }))
  return rules
}

export async function closeGate(scope: GateScope) {
  const allTypes = Object.values(chrome.declarativeNetRequest.ResourceType) as RT[]
  const rules = gateRules(scope, chrome.runtime.getURL('blocked.html'), chrome.runtime.id, allTypes)
  await chrome.declarativeNetRequest.updateSessionRules({ removeRuleIds: GATE_RULES, addRules: rules })
}

export async function openGate() {
  await chrome.declarativeNetRequest.updateSessionRules({ removeRuleIds: GATE_RULES })
}

// ---------- WebRTC ----------

/** Keeps WebRTC from sending UDP outside the proxy (it would reveal the real IP). */
export async function protectWebRtc(on: boolean) {
  const setting = chrome.privacy?.network?.webRTCIPHandlingPolicy
  if (!setting) return
  try {
    if (on) await setting.set({ value: 'disable_non_proxied_udp' as chrome.privacy.IPHandlingPolicy })
    else await setting.clear({})
  } catch { /* controlled by policy */ }
}

// ---------- badge ----------

export async function setBadge(kind: 'off' | 'ok' | 'blocked' | 'busy' | 'error') {
  const map = {
    off: { text: '', color: '#777' },
    ok: { text: 'ON', color: '#1b8a4a' },
    blocked: { text: '!', color: '#c62828' },
    busy: { text: '…', color: '#b26a00' },
    error: { text: '×', color: '#c62828' },
  }[kind]
  await chrome.action.setBadgeText({ text: map.text })
  await chrome.action.setBadgeBackgroundColor({ color: map.color })
}

// ---------- notifications ----------

export function notify(title: string, message: string) {
  chrome.notifications?.create(`rp-${Date.now()}`, { type: 'basic', iconUrl: 'icons/icon128.png', title, message, priority: 0 })
}
