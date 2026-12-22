package dev.resproxy.net

import dev.resproxy.data.Rule

import android.util.Log
import java.io.DataInputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketTimeoutException
import java.net.URI
import java.util.Collections
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import dev.resproxy.data.Protocol

/** A tiny thread-per-connection TCP server bound to 127.0.0.1 on an ephemeral port. */
abstract class LoopbackServer(private val name: String) {

    val bytesDown = AtomicLong()
    val bytesUp = AtomicLong()

    private val server = ServerSocket(0, 128, InetAddress.getByName("127.0.0.1"))
    private val pool: ExecutorService = Executors.newCachedThreadPool { r -> Thread(r, "$name-conn").apply { isDaemon = true } }
    private val open = Collections.newSetFromMap(java.util.concurrent.ConcurrentHashMap<Socket, Boolean>())
    /** Tailnet connections: not internet traffic, so a new or bad exit IP doesn't drop them ([closeConnections]). */
    private val kept = Collections.newSetFromMap(java.util.concurrent.ConcurrentHashMap<Socket, Boolean>())
    @Volatile private var running = false

    val port: Int get() = server.localPort

    /** Connections currently open (clients and their upstream sockets). */
    val openCount: Int get() = open.size

    fun start(): LoopbackServer {
        running = true
        Thread({
            while (running) {
                val client = try {
                    server.accept()
                } catch (e: IOException) {
                    // A failed accept (a client that gave up while queued, out of file descriptors, ...) must not end
                    // the loop: apps' connections would then hang with nothing noticing.
                    if (!running || server.isClosed) break
                    Log.w(TAG, "$name accept: ${e.message}")
                    runCatching { Thread.sleep(50) }
                    continue
                }
                open += client
                // Stopping meanwhile, or no thread to be had: this thread mustn't throw, an uncaught exception ends the
                // process and the VPN with it (F4). Checked after the add: stop() has gone through [open] or will.
                val taken = running && background {
                    try {
                        client.tcpNoDelay = true
                        // A client that connects and says nothing mustn't hold a thread forever (D1); relays reset it.
                        client.soTimeout = HANDSHAKE_MS
                        handle(client)
                    } catch (e: Throwable) {
                        // Not the message: it can name the site an app connected to (J7).
                        if (running) Log.d(TAG, "$name: ${e.javaClass.simpleName}")
                    } finally {
                        client.closeQuietly(); open -= client
                    }
                }
                if (!taken) {
                    client.closeQuietly(); open -= client
                    if (running) {
                        Log.w(TAG, "$name: no thread for a connection")
                        runCatching { Thread.sleep(50) }
                    }
                }
            }
        }, "$name-accept").apply { isDaemon = true }.start()
        return this
    }

    /** Called by [stop]. */
    protected open fun onStop() {}

    fun stop() {
        running = false
        onStop()
        runCatching { server.close() }
        // Everything, tailnet connections included (closeConnections keeps those).
        for (s in open) s.closeQuietly()
        pool.shutdownNow()
    }

    /** Drops every open connection (e.g. the exit IP turned out bad) but keeps accepting new ones. Tailnet ones stay. */
    fun closeConnections() {
        // The set changes while connections finish; its own iterator is safe for that (toList() isn't).
        for (s in open) if (s !in kept) s.closeQuietly()
    }

    /** Relays a tailnet connection: kept across exit IP changes, counted in [up] / [down] instead of the proxy totals. */
    protected fun relayTailnet(client: Socket, remote: Socket, clientIn: InputStream, up: AtomicLong, down: AtomicLong) {
        kept += client; kept += remote
        try {
            relay(client, remote, clientIn, upTotal = up, downTotal = down)
        } finally {
            kept -= client; kept -= remote
        }
    }

    protected abstract fun handle(client: Socket)

    /**
     * Relays an app's connection through the active chain and gives it one outcome in [health] (S2/S4): a success once
     * the first reply byte arrives; a failure once the app has sent something and waited [noResponseMs] for a reply
     * (the timer starts at its first byte sent, or right away when [sentAlready]: a plain HTTP request we forwarded),
     * or when it closes after sending with no reply. A connection that never sends and never gets anything (a
     * browser's preconnect) has no outcome.
     */
    protected fun relayCounted(
        client: Socket, remote: Socket, clientIn: InputStream, health: RelayHealth, host: String, noResponseMs: Long,
        sentAlready: Boolean = false, timer: ScheduledExecutorService = timers,
    ) {
        val gotData = AtomicBoolean(false)
        val counted = AtomicBoolean(false)
        val upCount = AtomicLong(if (sentAlready) 1 else 0)
        val watchdog = java.util.concurrent.atomic.AtomicReference<ScheduledFuture<*>?>()
        val noResponse = Runnable {
            if (!gotData.get() && upCount.get() > 0 && counted.compareAndSet(false, true)) health.failure(host, "no response")
        }
        val arm = { if (!counted.get()) watchdog.set(runCatching { timer.schedule(noResponse, noResponseMs, TimeUnit.MILLISECONDS) }.getOrNull()) }
        if (sentAlready) arm()
        try {
            relay(client, remote, clientIn, upCount = upCount,
                onFirstDown = { gotData.set(true); if (counted.compareAndSet(false, true)) health.success() },
                onFirstUp = if (sentAlready) null else arm)
        } finally {
            watchdog.get()?.cancel(false)
        }
        noResponse.run()
    }

    /** Runs [task] on this server's connection pool; false when it can't (stopped, or no thread to be had). */
    protected fun background(task: () -> Unit): Boolean = try {
        pool.execute(task); true
    } catch (e: Throwable) { // RejectedExecutionException, OutOfMemoryError (pthread_create failed)
        false
    }

    /** Tells the client its connection is open. When it is gone already, [remote] goes too: no relay owns it yet (F10). */
    protected fun answerOpen(remote: Socket, write: () -> Unit) {
        try {
            write()
        } catch (e: Throwable) {
            remote.closeQuietly(); throw e
        }
    }

    /**
     * Bidirectional copy; returns (bytes up, bytes down) once both directions have finished. Once the client is done
     * sending, a remote that stays silent for [HALF_CLOSE_IDLE_MS] is closed: one that silently died (no FIN, no RST,
     * e.g. a dead exit node or VPN path) would otherwise hold this connection and its threads forever.
     */
    protected fun relay(
        client: Socket, remote: Socket, clientIn: InputStream = client.getInputStream(), upCount: AtomicLong = AtomicLong(),
        upTotal: AtomicLong = bytesUp, downTotal: AtomicLong = bytesDown, onFirstDown: () -> Unit = {},
        onFirstUp: (() -> Unit)? = null,
    ): Pair<Long, Long> {
        runCatching { client.soTimeout = 0 }
        open += remote
        val reaper = java.util.concurrent.atomic.AtomicReference<ScheduledFuture<*>?>()
        val down = AtomicLong()
        try {
            if (!running) throw IOException("stopped") // stop() may not have seen remote
            val up = pool.submit {
                copy(clientIn, remote.getOutputStream(), upTotal, upCount, onFirstUp)
                runCatching { remote.shutdownOutput() }
                var seen = down.get()
                reaper.set(runCatching {
                    timers.scheduleWithFixedDelay({
                        val now = down.get()
                        if (now == seen) remote.closeQuietly() else seen = now
                    }, HALF_CLOSE_IDLE_MS, HALF_CLOSE_IDLE_MS, TimeUnit.MILLISECONDS)
                }.getOrNull())
            }
            copy(remote.getInputStream(), client.getOutputStream(), downTotal, down, onFirstDown)
            runCatching { client.shutdownOutput() }
            runCatching { up.get() }
            return upCount.get() to down.get()
        } finally {
            reaper.get()?.cancel(false)
            remote.closeQuietly(); open -= remote
        }
    }

    private fun copy(inp: InputStream, out: OutputStream, counter: AtomicLong, local: AtomicLong, onFirst: (() -> Unit)?) {
        val buf = ByteArray(32 * 1024)
        try {
            while (true) {
                val n = inp.read(buf)
                if (n < 0) break
                out.write(buf, 0, n)
                counter.addAndGet(n.toLong())
                if (local.getAndAdd(n.toLong()) == 0L) onFirst?.invoke()
            }
            out.flush()
        } catch (_: IOException) {
        }
    }

    protected companion object {
        const val TAG = "ResProxy"
        /** Time a client gets to finish its SOCKS5 / HTTP request before the connection is dropped. */
        const val HANDSHAKE_MS = 15_000
        const val HALF_CLOSE_IDLE_MS = 120_000L
        /** One timer thread for all relay watchdogs. */
        val timers: ScheduledExecutorService = Executors.newSingleThreadScheduledExecutor { r ->
            Thread(r, "relay-timer").apply { isDaemon = true }
        }
    }
}

/**
 * What the TUN relay has seen recently: lets the health loop tell "the proxy answers probes" apart
 * from "apps' connections actually work".
 */
class RelayHealth(
    /** Monotonic milliseconds (tests pass a fake clock). */
    private val clock: () -> Long = { System.nanoTime() / 1_000_000 },
) {
    /** Connections the tunnel engine opened to the relay, whatever became of them. */
    val accepted = AtomicLong()
    /** Connections whose upstream opened and that received data back. */
    val ok = AtomicLong()
    /** Upstream failed, or the app sent data and got nothing back (within [LocalSocksServer.NO_RESPONSE_MS]). */
    val failed = AtomicLong()
    /** The proxy answered but couldn't reach the target (SOCKS reply 1-8): the target's problem, not ours. */
    val refused = AtomicLong()
    /**
     * Targets in the fake-IP range that the tunnel engine couldn't map back to a name: an app kept an address from
     * before the engine restarted. Refused right away, so the app looks the name up again.
     */
    val staleFakeIps = AtomicLong()
    /** UDP associations open now: their datagrams go past the relay's byte counters (the engine-stall check). */
    val udpOpen = java.util.concurrent.atomic.AtomicInteger()
    @Volatile var lastOkAt = 0L
    @Volatile var lastFailAt = 0L
    @Volatile var lastError: String? = null

    /**
     * Every outcome gets the next number of one sequence ([seq]), so a reader can take exactly what happened since it
     * last looked (S3): the failures that started a streak happened before the poll that noticed them, and a time
     * window starting at that poll lost them.
     */
    private var seqNo = 0L
    private var lastOkSeq = 0L
    /** Recent failures: (sequence, monotonic time, host). Bounded. */
    private val failures = ArrayDeque<Triple<Long, Long, String>>()

    val seq: Long get() = synchronized(this) { seqNo }

    fun success() {
        ok.incrementAndGet(); lastOkAt = System.currentTimeMillis()
        synchronized(this) { lastOkSeq = ++seqNo }
    }

    fun failure(host: String, why: String?) {
        failed.incrementAndGet(); lastFailAt = System.currentTimeMillis(); lastError = redact(host, why)
        val now = clock()
        synchronized(this) {
            failures.addLast(Triple(++seqNo, now, host))
            while (failures.size > MAX_FAILURES) failures.removeFirst()
        }
    }

    /** The failures since the last success: how many, on how many different hosts, since when (monotonic ms). */
    data class Streak(val failures: Int, val hosts: Int, val since: Long, val sinceOk: Boolean)

    /**
     * The current run of failures with no success after them, counting only events after [afterSeq] (the reader's
     * reset point, e.g. the gate closing). Null when there is none.
     */
    fun streak(afterSeq: Long = 0): Streak? = synchronized(this) {
        val from = maxOf(afterSeq, lastOkSeq)
        val f = failures.filter { it.first > from }
        if (f.isEmpty()) null else Streak(f.size, f.map { it.third }.toSet().size, f.minOf { it.second }, lastOkSeq > afterSeq)
    }

    /** Monotonic now, for comparing with [Streak.since]. */
    fun now() = clock()

    /**
     * The failure without the app's destination: it goes to diag.log and logcat (J7), which must not become a
     * browsing history. The host is replaced wherever the error text repeats it.
     */
    internal fun redact(host: String, why: String?): String {
        val w = why ?: "failed"
        return if (host.isEmpty()) w else w.replace(host, "‹site›", ignoreCase = true)
    }

    fun summary() = "accepted ${accepted.get()}, ok ${ok.get()}, failed ${failed.get()}, refused ${refused.get()}, " +
        "stale fake IPs ${staleFakeIps.get()}" + (lastError?.let { "; last failure $it" } ?: "")

    companion object {
        private const val MAX_FAILURES = 128
    }
}

/**
 * The tunnel engine (hev) is alive but apps' new connections no longer reach the relay (S6). Progress is any new relay
 * connection or any byte through the relay (existing flows: a long download or upload is progress); demand is what
 * apps wrote into the TUN. Demand without progress for [quietMs] means stalled. An idle open connection no longer
 * hides it (the old check reset whenever any connection was open), and demand adds up across ticks instead of being
 * thrown away every 30 s, up to [maxWindowMs]. Open UDP associations bypass the relay's counters: no verdict then.
 */
class EngineStall(
    private val quietMs: Long = 30_000,
    private val minDemand: Long = 8_000,
    private val maxWindowMs: Long = 300_000,
    /** At most one stall verdict per this long (each one restarts the engine). */
    private val cooldownMs: Long = 120_000,
) {
    private var since = -1L
    private var accepted = 0L
    private var relayBytes = 0L
    private var appUp = 0L
    private var lastStall = Long.MIN_VALUE / 2

    /** Bytes apps sent with nothing reaching the relay, when that is a stall; else null. */
    fun tick(now: Long, accepted: Long, relayBytes: Long, appUp: Long, udpOpen: Boolean, judge: Boolean): Long? {
        val progress = accepted != this.accepted || relayBytes != this.relayBytes
        if (since < 0 || !judge || udpOpen || progress || now - since > maxWindowMs || appUp < this.appUp) {
            reset(now, accepted, relayBytes, appUp)
            return null
        }
        val demand = appUp - this.appUp
        if (now - since >= quietMs && demand > minDemand && now - lastStall >= cooldownMs) {
            lastStall = now
            reset(now, accepted, relayBytes, appUp)
            return demand
        }
        return null
    }

    private fun reset(now: Long, accepted: Long, relayBytes: Long, appUp: Long) {
        since = now; this.accepted = accepted; this.relayBytes = relayBytes; this.appUp = appUp
    }
}

/**
 * Local unauthenticated SOCKS5 that hev-socks5-tunnel talks to. Every app connection passes through
 * here, so upstream addresses are resolved fresh (with DoH fallback) and [health] reflects real traffic.
 * UDP ASSOCIATE is passed through to a SOCKS5 proxy when it is the whole chain ([Upstream.udpEndpoint]).
 */
class LocalSocksServer(
    /** Swappable: repairs keep this server (and its port), so the tunnel engine keeps running. Null: refuse. */
    @Volatile var upstream: Upstream?,
    val health: RelayHealth = RelayHealth(),
    /** Internet traffic waits here until the exit IP is known to be clean; null = always open. */
    private val gate: TrafficGate? = null,
    /** LAN bypass: connect local-network targets directly (needed when Android routes the LAN into the VPN). */
    private val lanDirect: () -> Boolean = { false },
    private val lanResolve: (String) -> InetAddress? = { LanTargets.resolve(it) },
    private val gateWaitMs: Long = GATE_WAIT_MS,
    private val noResponseMs: Long = NO_RESPONSE_MS,
    /** The tailnet route while the tailnet is on, else null. */
    private val tailnet: () -> TailnetRoute? = { null },
    /** Tailnet bytes (apps' upload / download), kept out of the proxy usage. */
    val tailnetUp: AtomicLong = AtomicLong(),
    val tailnetDown: AtomicLong = AtomicLong(),
    /**
     * Tailnet-only VPN (proxy off): UDP associations are answered here, DNS queries ([TailnetDns]) only, nothing goes to
     * a proxy. Only tailnet addresses are routed into that TUN, so the only UDP arriving is DNS to [Tailnet.DNS].
     */
    private val localDns: ((ByteArray) -> ByteArray?)? = null,
    /** Site rules while the proxy runs, else null. */
    private val rules: () -> RuleRoute? = { null },
    /**
     * Username / password clients must give (hev gets them in its config), null = none. Other apps on the device can
     * reach 127.0.0.1 too (one excluded from the VPN could use the tailnet, rules and the proxy through us, D1).
     */
    val login: LocalLogin? = null,
) : LoopbackServer("socks-relay") {

    override fun handle(client: Socket) {
        val inp = DataInputStream(client.getInputStream())
        val out = client.getOutputStream()
        if (inp.readUnsignedByte() != 5) return
        val methods = ByteArray(inp.readUnsignedByte()).also { inp.readFully(it) }
        if (login == null) out.write(byteArrayOf(5, 0))
        else {
            if (2 !in methods.map { it.toInt() }) { out.write(byteArrayOf(5, 0xFF.toByte())); return }
            out.write(byteArrayOf(5, 2))
            if (inp.readUnsignedByte() != 1) return
            val u = ByteArray(inp.readUnsignedByte()).also { inp.readFully(it) }
            val pw = ByteArray(inp.readUnsignedByte()).also { inp.readFully(it) }
            if (!login.matches(u, pw)) { out.write(byteArrayOf(1, 1)); return }
            out.write(byteArrayOf(1, 0))
        }
        health.accepted.incrementAndGet()
        if (inp.readUnsignedByte() != 5) return
        val cmd = inp.readUnsignedByte()
        inp.readUnsignedByte()
        val host = when (inp.readUnsignedByte()) {
            1 -> ByteArray(4).also { inp.readFully(it) }.let { InetAddress.getByAddress(it).hostAddress!! }
            4 -> ByteArray(16).also { inp.readFully(it) }.let { InetAddress.getByAddress(it).hostAddress!! }
            3 -> ByteArray(inp.readUnsignedByte()).also { inp.readFully(it) }.let { String(it) }
            else -> return
        }
        val port = inp.readUnsignedShort()
        when (cmd) {
            1 -> connect(client, inp, out, host, port)
            3 -> udpAssociate(client, inp, out)
            else -> out.write(reply(7))
        }
    }

    private fun connect(client: Socket, inp: DataInputStream, out: OutputStream, host: String, port: Int) {
        // Tailnet first: not internet (no gate, no exit IP, not proxy health), and a bare MagicDNS name like `nas` would
        // otherwise count as a LAN name.
        val tn = tailnet()
        if (tn != null && tn.matches(host)) {
            val remote = try {
                tn.open(host, port)
            } catch (e: IOException) {
                out.write(reply((e as? SocksRefusedException)?.code ?: 4)); return
            }
            answerOpen(remote) { out.write(reply(0)) }
            relayTailnet(client, remote, inp, tailnetUp, tailnetDown)
            return
        }
        if (isFakeDnsIp(host)) {
            // Only the tunnel engine hands these out; one it can't map back to a name is useless to any proxy.
            health.staleFakeIps.incrementAndGet()
            out.write(reply(4)); return // host unreachable
        }
        val lan = if (lanDirect()) lanResolve(host) else null
        if (lan != null) {
            val remote = Socket()
            try {
                remote.connect(InetSocketAddress(lan, port), 10_000)
                remote.tcpNoDelay = true
            } catch (e: IOException) {
                remote.closeQuietly()
                out.write(reply(5)); return
            }
            answerOpen(remote) { out.write(reply(0)) }
            relay(client, remote, inp)
            return
        }
        val rr = rules()
        val rule = rr?.target(host)
        if (rr != null && rule != null) {
            // Not the active chain: no gate of its, no health, kept across its rotations, counted apart.
            val remote = try {
                openRule(rr, rule, host, port)
            } catch (e: IOException) {
                out.write(reply((e as? SocksRefusedException)?.code ?: 5)); return
            }
            answerOpen(remote) { out.write(reply(0)) }
            relayTailnet(client, remote, inp, rr.up, rr.down)
            return
        }
        if (gate != null && !gate.await(gateWaitMs)) { out.write(reply(2)); return } // 2 = not allowed by ruleset
        val up = upstream ?: run { out.write(reply(1)); return }
        val remote = try {
            up.open(host, port)
        } catch (e: IOException) {
            if (e is SocksRefusedException) health.refused.incrementAndGet() // target refused ≠ broken proxy
            else health.failure(host, e.message)
            out.write(reply(if (e is SocksRefusedException) e.code else 5)); return
        }
        answerOpen(remote) { out.write(reply(0)) }
        relayCounted(client, remote, inp, health, host, noResponseMs)
    }

    private fun udpAssociate(client: Socket, inp: DataInputStream, out: OutputStream) {
        // UDP has no target until the first datagram: with site rules it goes nowhere (apps fall back to TCP), as no
        // rule could be applied to it.
        if (rules() != null) { out.write(reply(7)); return }
        localDns?.let { return dnsAssociate(client, out, it) }
        val up = upstream ?: run { out.write(reply(1)); return }
        if (gate != null && !gate.isOpen) { out.write(reply(2)); return }
        val ep = up.udpEndpoint?.takeIf { it.protocol == Protocol.SOCKS5 } ?: run { out.write(reply(7)); return }
        val (ctrl, relayAddr) = try {
            Socks5Client.udpAssociate(ep, 10_000)
        } catch (e: IOException) {
            out.write(reply(7)); return
        }
        val a = relayAddr.address.address
        answerOpen(ctrl) {
            out.write(byteArrayOf(5, 0, 0, if (a.size == 4) 1 else 4) + a + byteArrayOf((relayAddr.port shr 8).toByte(), relayAddr.port.toByte()))
        }
        health.udpOpen.incrementAndGet()
        try {
            relay(client, ctrl, inp) // keeps the association alive until either side closes
        } finally {
            health.udpOpen.decrementAndGet()
        }
    }

    private val dnsLimiter = DnsLimiter()

    /**
     * A SOCKS5 UDP association answered locally: datagrams to port 53 get [dns]'s answer, others are dropped. hev opens
     * one per app socket and keeps it for a minute, so it takes one thread and ends after [DNS_IDLE_MS] without a query
     * (hev then opens a new one if the app sends again); queries go through [dnsLimiter].
     */
    private fun dnsAssociate(client: Socket, out: OutputStream, dns: (ByteArray) -> ByteArray?) {
        val udp = DatagramSocket(0, InetAddress.getByName("127.0.0.1"))
        try {
            udp.soTimeout = 1_000
            out.write(byteArrayOf(5, 0, 0, 1, 127, 0, 0, 1, (udp.localPort shr 8).toByte(), udp.localPort.toByte()))
            val buf = ByteArray(16 * 1024)
            var lastQuery = System.nanoTime()
            while (!client.isClosed) { // stop() and closeConnections() close it
                val p = DatagramPacket(buf, buf.size)
                try {
                    udp.receive(p)
                } catch (_: SocketTimeoutException) {
                    if (System.nanoTime() - lastQuery > DNS_IDLE_MS * 1_000_000) break
                    continue
                }
                val (header, payload) = socksUdpSplit(buf, p.length) ?: continue
                if (header.port != 53) continue
                lastQuery = System.nanoTime()
                val from = p.socketAddress
                dnsLimiter.submit(payload, ::background, dns) { answer ->
                    val reply = header.bytes + answer
                    udp.send(DatagramPacket(reply, reply.size, from))
                }
            }
        } finally {
            udp.close()
        }
    }

    private fun reply(code: Int) = byteArrayOf(5, code.toByte(), 0, 1, 0, 0, 0, 0, 0, 0)

    /** A SOCKS5 UDP header: its raw bytes (reused for the reply) and the destination port. */
    internal class UdpHeader(val bytes: ByteArray, val port: Int)

    companion object {
        /** Splits a SOCKS5 UDP datagram into header and payload; null for fragments and malformed ones. */
        internal fun socksUdpSplit(buf: ByteArray, len: Int): Pair<UdpHeader, ByteArray>? {
            if (len < 4 || buf[2].toInt() != 0) return null
            val addrEnd = when (buf[3].toInt()) {
                1 -> 4 + 4
                4 -> 4 + 16
                3 -> if (len > 4) 5 + (buf[4].toInt() and 0xff) else return null
                else -> return null
            }
            if (len < addrEnd + 2) return null
            val port = (buf[addrEnd].toInt() and 0xff shl 8) or (buf[addrEnd + 1].toInt() and 0xff)
            return UdpHeader(buf.copyOf(addrEnd + 2), port) to buf.copyOfRange(addrEnd + 2, len)
        }

        /** How long a new connection waits for a check in progress before it is refused (hev gives up after 10 s). */
        const val GATE_WAIT_MS = 8_000L
        /** An app that sent data and got nothing back for this long has a dead connection. */
        const val NO_RESPONSE_MS = 20_000L
        /** Longer than any answer takes (the tailnet's DNS 4 s, then the network's 5 s). */
        const val DNS_IDLE_MS = 12_000L

        /** hev's fake-IP DNS range (HevConfig mapdns: 198.19.0.0/16). */
        fun isFakeDnsIp(host: String): Boolean {
            val p = host.split('.')
            if (p.size != 4 || p.any { it.toIntOrNull() !in 0..255 }) return false
            return p[0] == "198" && p[1] == "19"
        }
    }
}

/**
 * Local HTTP proxy (CONNECT + absolute-URI requests) that injects the provider credentials.
 * Used as the system HTTP proxy in proxy-only mode, and by the app itself for exit-IP and
 * health checks in every mode.
 */
/** Opens a rule's target: BLOCK refused (2), DIRECT this device's own connection, else the rule chain. */
internal fun openRule(rr: RuleRoute, rule: String, host: String, port: Int): Socket = when (rule) {
    Rule.BLOCK -> throw SocksRefusedException("$host: blocked by a site rule", 2)
    Rule.DIRECT -> Socket().also { s ->
        try {
            s.connect(InetSocketAddress(Resolver.resolve(host), port), 10_000)
            s.tcpNoDelay = true
        } catch (e: IOException) {
            s.closeQuietly(); throw e
        }
    }
    else -> rr.openChain(rule, host, port)
}

class LocalHttpProxy(
    /** Swappable (proxy-only mode keeps this server, and the system proxy setting, across rebuilds). Null: refuse. */
    @Volatile var upstream: Upstream?,
    private val gate: TrafficGate? = null,
    /** Proxy-only mode: tailnet targets skip the gate and the residential proxy. */
    private val tailnet: () -> TailnetRoute? = { null },
    private val tailnetUp: AtomicLong = AtomicLong(),
    private val tailnetDown: AtomicLong = AtomicLong(),
    /** Proxy-only mode: site rules. */
    private val rules: () -> RuleRoute? = { null },
    /**
     * The app's own ungated check proxies require this token as the Proxy-Authorization password (D1: another app on
     * the device could otherwise use the proxy through them while the gate is closed). The system proxy of proxy-only
     * mode can't: apps don't send credentials to it. The token is found by port ([LocalProxyAuth]).
     */
    private val token: String? = null,
    /**
     * Proxy-only's system proxy: apps' requests through the active chain get the same outcomes as the TUN relay's
     * (S8), so the health loop sees apps that get no answers. Null for the app's own check proxies.
     */
    private val health: RelayHealth? = null,
    private val noResponseMs: Long = LocalSocksServer.NO_RESPONSE_MS,
) : LoopbackServer("http-proxy") {
    init { token?.let { LocalProxyAuth.register(port, it) } }

    override fun onStop() { LocalProxyAuth.unregister(port) }

    override fun handle(client: Socket) {
        val inp = client.getInputStream()
        val out = client.getOutputStream()
        val head = readHead(inp) ?: return
        val lines = head.split("\r\n").filter { it.isNotEmpty() }
        val parts = lines.first().split(' ')
        if (parts.size < 3) return respond(out, 400, "Bad Request")
        val (method, target, version) = parts
        if (token != null && !LocalProxyAuth.authorized(lines.drop(1), token)) {
            val b = "Proxy authentication required".toByteArray()
            out.write(("HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"resproxy\"\r\n" +
                "Content-Length: ${b.size}\r\nConnection: close\r\n\r\n").toByteArray())
            out.write(b); out.flush()
            return
        }

        if (method.equals("CONNECT", ignoreCase = true)) {
            val (host, port) = splitAuthority(target, 443) ?: return respond(out, 400, "Bad Request")
            val tn = tailnet()?.takeIf { it.matches(host) }
            val rr = if (tn == null) rules() else null
            val rule = rr?.target(host)
            val remote = (when {
                tn != null -> openTailnet(out, tn, host, port)
                rule != null -> openRuleOr502(out, rr, rule, host, port)
                else -> openOr502(out, host, port)
            }) ?: return
            answerOpen(remote) {
                out.write("$version 200 Connection established\r\n\r\n".toByteArray())
                out.flush()
            }
            when {
                tn != null -> relayTailnet(client, remote, inp, tailnetUp, tailnetDown)
                rule != null -> relayTailnet(client, remote, inp, rr.up, rr.down)
                health != null -> relayCounted(client, remote, inp, health, host, noResponseMs)
                else -> relay(client, remote, inp)
            }
            return
        }

        val uri = runCatching { URI(target) }.getOrNull()
        if (uri?.host == null || uri.scheme?.lowercase() != "http") return respond(out, 400, "Bad Request")
        val port = if (uri.port > 0) uri.port else 80
        val path = (uri.rawPath?.ifEmpty { "/" } ?: "/") + (uri.rawQuery?.let { "?$it" } ?: "")
        val hop = setOf("proxy-connection", "proxy-authorization", "connection", "keep-alive")
        val rewritten = buildString {
            append(method).append(' ').append(path).append(' ').append(version).append("\r\n")
            lines.drop(1).filter { it.substringBefore(':').trim().lowercase() !in hop }
                .forEach { append(it).append("\r\n") }
            append("Connection: close\r\n\r\n")
        }
        val tn = tailnet()?.takeIf { it.matches(uri.host) }
        val rr = if (tn == null) rules() else null
        val rule = rr?.target(uri.host)
        val remote = (when {
            tn != null -> openTailnet(out, tn, uri.host, port)
            rule != null -> openRuleOr502(out, rr, rule, uri.host, port)
            else -> openOr502(out, uri.host, port)
        }) ?: return
        answerOpen(remote) { remote.getOutputStream().apply { write(rewritten.toByteArray(Charsets.ISO_8859_1)); flush() } }
        when {
            tn != null -> relayTailnet(client, remote, inp, tailnetUp, tailnetDown)
            rule != null -> relayTailnet(client, remote, inp, rr.up, rr.down)
            // The request went out already: the reply timer starts now.
            health != null -> relayCounted(client, remote, inp, health, uri.host, noResponseMs, sentAlready = true)
            else -> relay(client, remote, inp)
        }
    }

    private fun openTailnet(out: OutputStream, tn: TailnetRoute, host: String, port: Int): Socket? = try {
        tn.open(host, port)
    } catch (e: IOException) {
        respond(out, 502, "Bad Gateway", "Tailnet: ${e.message ?: "device not reachable"}"); null
    }

    private fun openRuleOr502(out: OutputStream, rr: RuleRoute, rule: String, host: String, port: Int): Socket? = try {
        openRule(rr, rule, host, port)
    } catch (e: IOException) {
        if (rule == Rule.BLOCK) respond(out, 403, "Forbidden", "Blocked by a site rule") else respond(out, 502, "Bad Gateway", e.message ?: "upstream error")
        null
    }

    private fun openOr502(out: OutputStream, host: String, port: Int): Socket? {
        health?.accepted?.incrementAndGet()
        if (gate != null && !gate.await(LocalSocksServer.GATE_WAIT_MS)) {
            respond(out, 503, "Service Unavailable", "Traffic is blocked until ResProxy finds a clean IP")
            return null
        }
        // Reconnecting (no upstream) is a deliberate refusal, not a failure of the chain.
        val up = upstream ?: run { respond(out, 502, "Bad Gateway", "ResProxy is reconnecting"); return null }
        return try {
            up.open(host, port)
        } catch (e: IOException) {
            if (e is SocksRefusedException) health?.refused?.incrementAndGet() else health?.failure(host, e.message)
            respond(out, 502, "Bad Gateway", e.message ?: "upstream error"); null
        }
    }

    private fun respond(out: OutputStream, code: Int, reason: String, body: String = reason) {
        val b = body.toByteArray()
        out.write("HTTP/1.1 $code $reason\r\nContent-Type: text/plain\r\nContent-Length: ${b.size}\r\nConnection: close\r\n\r\n".toByteArray())
        out.write(b)
        out.flush()
    }

    internal companion object {
        fun splitAuthority(authority: String, defaultPort: Int): Pair<String, Int>? {
            if (authority.startsWith("[")) {
                val end = authority.indexOf(']').takeIf { it > 0 } ?: return null
                val port = authority.substring(end + 1).removePrefix(":").toIntOrNull() ?: defaultPort
                return authority.substring(1, end) to port
            }
            val i = authority.lastIndexOf(':')
            if (i < 0) return authority to defaultPort
            val port = authority.substring(i + 1).toIntOrNull() ?: return null
            return authority.substring(0, i) to port
        }
    }
}

/** A random username / password for one local listener (hev ↔ relay). */
class LocalLogin(val user: String = randomToken(8), val pass: String = randomToken(16)) {
    fun matches(u: ByteArray, p: ByteArray): Boolean =
        java.security.MessageDigest.isEqual(u, user.toByteArray()) and java.security.MessageDigest.isEqual(p, pass.toByteArray())

    companion object {
        fun randomToken(bytes: Int): String {
            val b = ByteArray(bytes).also { java.security.SecureRandom().nextBytes(it) }
            return b.joinToString("") { "%02x".format(it) }
        }
    }
}

/**
 * Tokens of the app's own local HTTP proxies by port, so the app's HTTP clients (reputation checks, probes) can
 * authenticate to them without passing the token around.
 */
object LocalProxyAuth {
    private val tokens = java.util.concurrent.ConcurrentHashMap<Int, String>()

    fun register(port: Int, token: String) { tokens[port] = token }
    fun unregister(port: Int) { tokens.remove(port) }
    fun token(port: Int): String? = tokens[port]

    /** `Proxy-Authorization: Basic base64(any:token)` among [headers]. */
    fun authorized(headers: List<String>, token: String): Boolean {
        val v = headers.firstOrNull { it.substringBefore(':').trim().equals("proxy-authorization", true) }
            ?.substringAfter(':')?.trim() ?: return false
        if (!v.startsWith("Basic ", true)) return false
        val decoded = runCatching { String(java.util.Base64.getDecoder().decode(v.substring(6).trim()), Charsets.UTF_8) }.getOrNull() ?: return false
        return java.security.MessageDigest.isEqual(decoded.substringAfter(':', "").toByteArray(), token.toByteArray())
    }

    fun header(token: String): String =
        "Basic " + java.util.Base64.getEncoder().encodeToString("resproxy:$token".toByteArray(Charsets.UTF_8))
}
