// Site rule match entries (shared/FORMAT.md → Rules). Chrome only stores rules, but it normalises their entries the
// same way the phone apps do, so a backup round trip never carries an entry the relays can't parse.
// Vector: shared/test-vectors/rules.json → normalize.

import { isHostName, isIPv4, isIPv6 } from './net'

/** A typed match entry → the stored entry, or null when it isn't a domain, an IP or a CIDR. */
export function normalizeMatch(input: string): string | null {
  let t = input.trim().toLowerCase()
  if (!t) return null
  t = t.replace(/^[a-z][a-z0-9+.-]*:\/\//, '')
  if (t.startsWith('[')) {
    // [v6] or [v6]:port (anything after it, e.g. a path, goes too)
    const end = t.indexOf(']')
    if (end < 0) return null
    const v6 = t.slice(1, end)
    return isIPv6(v6) ? v6 : null
  }
  const cidr = /^([^/?#]+)\/(\d+)$/.exec(t)
  if (cidr && (isIPv4(cidr[1]) || isIPv6(cidr[1]))) {
    const max = isIPv4(cidr[1]) ? 32 : 128
    const bits = Number(cidr[2])
    return cidr[2].length <= 3 && bits <= max ? `${cidr[1]}/${bits}` : null
  }
  t = t.replace(/[/?#].*$/, '')
  t = t.slice(t.lastIndexOf('@') + 1)
  if (isIPv6(t)) return t
  t = t.replace(/:\d*$/, '')
  t = t.replace(/^\*\./, '').replace(/^\./, '').replace(/\.$/, '')
  if (!t) return null
  return isHostName(t) ? t : null
}

/** Normalised, without duplicates; entries that aren't valid are dropped. */
export function normalizeMatches(list: string[]): string[] {
  const out: string[] = []
  for (const m of list) {
    const n = normalizeMatch(m)
    if (n !== null && !out.includes(n)) out.push(n)
  }
  return out
}
