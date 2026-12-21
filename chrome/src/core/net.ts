// Address helpers shared by the parsers (no DNS, no chrome.*).

const OCTET = '(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])'
const IPV4 = new RegExp(`^${OCTET}(\\.${OCTET}){3}$`)

/** Dotted-quad IPv4, every octet 0–255 without leading zeros. */
export const isIPv4 = (s: string): boolean => IPV4.test(s)

/** An IPv6 literal without brackets or zone (`2001:db8::1`, `::ffff:1.2.3.4`). */
export function isIPv6(s: string): boolean {
  if (!s.includes(':') || !/^[0-9a-fA-F:.]+$/.test(s)) return false
  try {
    new URL(`http://[${s}]/`)
    return true
  } catch {
    return false
  }
}

export const isIp = (s: string): boolean => isIPv4(s) || isIPv6(s)

/** A host name made of ASCII labels (letters, digits, `-`, `_`), or an IP address. */
export function isHostName(s: string): boolean {
  if (isIp(s)) return true
  if (!s || s.length > 253) return false
  const labels = s.split('.')
  if (labels.every((l) => /^\d+$/.test(l))) return false
  return labels.every((l) => /^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$/i.test(l))
}
