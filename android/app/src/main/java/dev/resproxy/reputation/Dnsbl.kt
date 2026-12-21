package dev.resproxy.reputation

import java.net.InetAddress
import java.net.UnknownHostException

/** Reversed-octet DNS blacklist lookups (IPv4 only). */
object Dnsbl {

    val zones = listOf(
        SourceId.DNSBL_SPAMHAUS to "zen.spamhaus.org",
        SourceId.DNSBL_SPAMCOP to "bl.spamcop.net",
        SourceId.DNSBL_BARRACUDA to "b.barracudacentral.org",
        SourceId.DNSBL_UCEPROTECT to "dnsbl-1.uceprotect.net",
    )

    /**
     * One DNSBL for [ip]. No answer can mean "not listed" or "the resolver failed" (an `UnknownHostException` is both),
     * so the zone's test entry 127.0.0.2 (`2.0.0.127.<zone>`, listed by every DNSBL) is asked too: if that isn't
     * answered from 127.0.0.0/8 the source failed (shared/FORMAT.md → Reputation verdict, D2).
     */
    fun lookup(source: SourceId, zone: String, ip: String, resolve: (String) -> List<String> = ::resolveA): SourceResult {
        val octets = ip.split('.')
        if (octets.size != 4 || dev.resproxy.net.IpLiteral.parseV4(ip) == null) return SourceResult.failed(source, "IPv6 not supported")
        val name = octets.reversed().joinToString(".") + "." + zone
        fun query(n: String): List<String>? = try {
            resolve(n).ifEmpty { null }
        } catch (e: Exception) {
            null
        }
        val control = query("2.0.0.127.$zone")
        val answers = if (control == null) null else query(name)
        return classify(source, answers, control)
    }

    /** [answers]: the lookup's addresses (null = no answer); [control]: the test entry's (null = no answer). */
    internal fun classify(source: SourceId, answers: List<String>?, control: List<String>?): SourceResult {
        fun loop(a: String) = dev.resproxy.net.IpLiteral.parseV4(a)?.let { (it[0].toInt() and 0xff) == 127 } == true
        fun refused(a: String) = a.startsWith("127.255.255.")
        if (control.isNullOrEmpty() || control.none { loop(it) && !refused(it) }) {
            return SourceResult.failed(source, if (control.orEmpty().any(::refused)) "Query refused by blacklist (resolver blocked)" else "Blacklist lookup failed")
        }
        return interpret(source, answers.orEmpty())
    }

    internal fun interpret(source: SourceId, answers: List<String>): SourceResult {
        if (answers.isEmpty()) return SourceResult(source, listed = false)
        fun loop(a: String) = dev.resproxy.net.IpLiteral.parseV4(a)?.let { (it[0].toInt() and 0xff) == 127 } == true
        // Anything outside 127.0.0.0/8 is a resolver answering every name (or hijacking), not a listing.
        if (answers.any { !loop(it) }) return SourceResult.failed(source, "Blacklist answered an unexpected address")
        // 127.255.255.x: Spamhaus refusing the query (e.g. via a public resolver) — not a listing.
        if (answers.any { it.startsWith("127.255.255.") }) {
            return SourceResult.failed(source, "Query refused by blacklist (resolver blocked)")
        }
        if (source == SourceId.DNSBL_SPAMHAUS) {
            val codes = answers.mapNotNull { it.substringAfterLast('.').toIntOrNull() }
            val pbl = codes.any { it == 10 || it == 11 }
            val abuse = codes.filter { it != 10 && it != 11 }
            if (abuse.isEmpty()) {
                return SourceResult(
                    source, listed = false,
                    note = if (pbl) "In PBL (end-user/residential range) — expected for residential IPs" else null,
                )
            }
            val lists = abuse.map { if (it == 2 || it == 3 || it == 9) "SBL" else if (it in 4..7) "XBL" else "code $it" }.distinct()
            return SourceResult(source, listed = true, note = "Listed in ${lists.joinToString("/")}")
        }
        return SourceResult(source, listed = true, note = answers.joinToString())
    }

    private fun resolveA(name: String): List<String> =
        InetAddress.getAllByName(name).mapNotNull { it.hostAddress }
}
