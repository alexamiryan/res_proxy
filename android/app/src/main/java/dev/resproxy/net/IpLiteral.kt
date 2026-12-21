package dev.resproxy.net

import java.net.InetAddress

/**
 * IP literals parsed numerically, never by `InetAddress.getByName`: that falls back to a DNS lookup (outside the VPN,
 * since this app is excluded from it) for anything it can't parse, e.g. `x:y.example.com` or `999.1.1.1`.
 */
object IpLiteral {
    /** The address bytes (4 or 16) of an IPv4 or IPv6 literal (brackets and an IPv6 `%zone` allowed), else null. */
    fun parse(host: String): ByteArray? {
        var s = host.trim()
        if (s.startsWith("[") && s.endsWith("]")) s = s.substring(1, s.length - 1)
        if (s.isEmpty()) return null
        if (':' !in s) return parseV4(s)
        return parseV6(s.substringBefore('%'))
    }

    fun isLiteral(host: String) = parse(host) != null

    /** The address for a literal; no DNS. */
    fun address(host: String): InetAddress? = parse(host)?.let { InetAddress.getByAddress(it) }

    fun parseV4(s: String): ByteArray? {
        val p = s.split('.')
        if (p.size != 4) return null
        val out = ByteArray(4)
        for (i in 0 until 4) {
            val x = p[i]
            if (x.isEmpty() || x.length > 3 || !x.all { it in '0'..'9' }) return null
            val v = x.toInt()
            if (v > 255) return null
            out[i] = v.toByte()
        }
        return out
    }

    private fun parseV6(s: String): ByteArray? {
        if (s.isEmpty() || !s.all { it in '0'..'9' || it.lowercaseChar() in 'a'..'f' || it == ':' || it == '.' }) return null
        val dbl = s.indexOf("::")
        if (dbl >= 0 && s.indexOf("::", dbl + 1) >= 0) return null
        fun groups(part: String, allowV4Tail: Boolean): List<Int>? {
            if (part.isEmpty()) return emptyList()
            val g = part.split(':')
            val out = mutableListOf<Int>()
            for ((i, x) in g.withIndex()) {
                if (i == g.size - 1 && allowV4Tail && '.' in x) {
                    val v4 = parseV4(x) ?: return null
                    out += ((v4[0].toInt() and 0xff) shl 8) or (v4[1].toInt() and 0xff)
                    out += ((v4[2].toInt() and 0xff) shl 8) or (v4[3].toInt() and 0xff)
                    continue
                }
                if (x.isEmpty() || x.length > 4 || '.' in x) return null
                out += x.toInt(16)
            }
            return out
        }
        val words: List<Int> = if (dbl >= 0) {
            val head = groups(s.substring(0, dbl), false) ?: return null
            val tail = groups(s.substring(dbl + 2), true) ?: return null
            if (head.size + tail.size > 7) return null
            head + List(8 - head.size - tail.size) { 0 } + tail
        } else {
            groups(s, true)?.takeIf { it.size == 8 } ?: return null
        }
        val b = ByteArray(16)
        for (i in 0 until 8) {
            b[2 * i] = (words[i] shr 8).toByte()
            b[2 * i + 1] = words[i].toByte()
        }
        return b
    }
}
