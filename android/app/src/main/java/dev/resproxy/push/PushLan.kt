package dev.resproxy.push

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
import android.net.wifi.WifiManager
import android.os.Build
import dev.resproxy.data.DiagLog
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.channels.awaitClose
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.callbackFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import kotlin.coroutines.resume

/** A session over TCP. The app is outside its own VPN, so these sockets use the Wi-Fi directly. */
class SocketLink(private val socket: Socket) : PushLink {
    override val input: InputStream = socket.getInputStream()
    override val output: OutputStream = socket.getOutputStream()
    override val peer: String = socket.inetAddress?.hostAddress.orEmpty()
    override val via = "LAN"
    override fun timeout(ms: Int) { runCatching { socket.soTimeout = ms } }
    override fun close() { runCatching { socket.close() } }

    companion object {
        /** Connects to the first of [addrs] that answers (IPv4 first, [perTryMs] each). */
        suspend fun connect(addrs: List<InetSocketAddress>, perTryMs: Int = 3_000): SocketLink = withContext(Dispatchers.IO) {
            var last: Exception? = null
            for (a in addrs.sortedBy { if (it.address is Inet4Address) 0 else 1 }) {
                val s = Socket()
                try {
                    s.connect(a, perTryMs)
                    return@withContext SocketLink(s)
                } catch (e: Exception) {
                    runCatching { s.close() }
                    DiagLog.log("push: couldn't reach ${a.address?.hostAddress}:${a.port}: ${e.message ?: e.javaClass.simpleName}")
                    last = e
                }
            }
            throw IOException(if (last == null) "No address to connect to" else "Can't reach it on this network (${last.message ?: "no answer"})")
        }

        /** `host:port` strings (a QR code's addresses). */
        fun parse(hostPorts: List<String>): List<InetSocketAddress> = hostPorts.mapNotNull { hp ->
            val i = hp.lastIndexOf(':')
            if (i <= 0) return@mapNotNull null
            val port = hp.substring(i + 1).toIntOrNull()?.takeIf { it in 1..65535 } ?: return@mapNotNull null
            // Only literal addresses, parsed without DNS: a QR code must not make us look names up.
            val addr = dev.resproxy.net.IpLiteral.address(hp.substring(0, i)) ?: return@mapNotNull null
            InetSocketAddress(addr, port)
        }
    }
}

/** Accepts LAN connections for the [PushReceiver] while the window is open. */
class PushLanListener(
    private val scope: CoroutineScope,
    private val receiver: PushReceiver,
    /** Whether a connection that arrived on this local address may go on: Wi-Fi / Ethernet only (A8). */
    private val allowLocal: (InetAddress) -> Boolean = { true },
) {
    private var server: ServerSocket? = null
    private var job: Job? = null

    val port: Int get() = server?.localPort ?: 0

    fun start(): Int {
        server?.let { return it.localPort }
        val s = runCatching { ServerSocket().apply { reuseAddress = true; bind(InetSocketAddress(Frames.PORT)) } }
            .getOrElse { ServerSocket(0) }
        server = s
        job = scope.launch(Dispatchers.IO) {
            while (true) {
                val c = runCatching { s.accept() }.getOrNull() ?: break
                val local = c.localAddress
                if (local == null || !allowLocal(local)) {
                    DiagLog.log("push: refused a connection that didn't arrive over Wi-Fi / Ethernet")
                    runCatching { c.close() }
                    continue
                }
                receiver.accept(SocketLink(c))
            }
        }
        DiagLog.log("push: accepting on the LAN, port ${s.localPort}")
        return s.localPort
    }

    fun stop() {
        runCatching { server?.close() }
        server = null
        job?.cancel()
        job = null
    }
}

/** A device on the LAN with its push window open (from Bonjour / NSD). */
data class LanTarget(val name: String, val addrs: List<InetSocketAddress>, val platform: String)

/** Bonjour advertising and discovery through NSD, plus what the LAN side needs from the system. */
class PushNsd(private val context: Context) {
    private val nsd = context.getSystemService(NsdManager::class.java)
    private var reg: NsdManager.RegistrationListener? = null
    /** Our own instance name as NSD settled it (a clash gets " (2)"): left out of discovery. */
    @Volatile var ownName: String? = null
        private set

    // Many phones drop multicast (mDNS) in Wi-Fi power saving unless an app holds this: then nobody finds us, or we
    // find nobody. Counted: the receiver's window and the sender's page each hold it while they run.
    private val multicast: WifiManager.MulticastLock? = runCatching {
        context.applicationContext.getSystemService(WifiManager::class.java)
            ?.createMulticastLock("resproxy-push")?.apply { setReferenceCounted(true) }
    }.getOrNull()

    private fun holdMulticast(on: Boolean) {
        runCatching {
            val m = multicast ?: return
            if (on) m.acquire() else if (m.isHeld) m.release()
        }.onFailure { DiagLog.log("push: multicast lock", it) }
    }

    fun register(name: String, listenPort: Int) {
        unregister()
        val info = NsdServiceInfo().apply {
            serviceName = name.take(63)
            serviceType = Frames.SERVICE
            port = listenPort
            setAttribute("v", "1")
            setAttribute("platform", "android")
        }
        val l = object : NsdManager.RegistrationListener {
            override fun onServiceRegistered(i: NsdServiceInfo) {
                ownName = i.serviceName
                DiagLog.log("push: advertising on the LAN as “${i.serviceName}”")
            }
            override fun onRegistrationFailed(i: NsdServiceInfo, code: Int) { DiagLog.log("push: Bonjour registration failed ($code)") }
            override fun onServiceUnregistered(i: NsdServiceInfo) {}
            override fun onUnregistrationFailed(i: NsdServiceInfo, code: Int) {}
        }
        holdMulticast(true)
        runCatching { nsd.registerService(info, NsdManager.PROTOCOL_DNS_SD, l); reg = l }
            .onFailure { DiagLog.log("push: Bonjour", it); holdMulticast(false) }
    }

    fun unregister() {
        reg?.let { runCatching { nsd.unregisterService(it) }; holdMulticast(false) }
        reg = null
        ownName = null
    }

    private val resolveLock = Mutex()

    /** Devices advertising `_resproxy._tcp` while collected; each emission is the whole current list. */
    fun discover(): Flow<List<LanTarget>> = callbackFlow {
        val found = linkedMapOf<String, LanTarget>()
        val pending = mutableSetOf<String>()
        fun publish() { trySend(synchronized(found) { found.values.toList() }) }
        val l = object : NsdManager.DiscoveryListener {
            override fun onDiscoveryStarted(t: String) { DiagLog.log("push: looking for devices on the LAN") }
            override fun onDiscoveryStopped(t: String) {}
            override fun onStartDiscoveryFailed(t: String, code: Int) { DiagLog.log("push: Bonjour discovery failed ($code)") }
            override fun onStopDiscoveryFailed(t: String, code: Int) {}
            override fun onServiceFound(i: NsdServiceInfo) {
                val n = i.serviceName
                if (n == ownName) return
                synchronized(pending) { if (!pending.add(n)) return }
                launch {
                    try {
                        // A resolve that fails once (busy daemon, lost packet) used to hide the device for good.
                        for (attempt in 1..4) {
                            val r = resolveLock.withLock { resolve(i) }
                            val addrs = r?.let(::addresses).orEmpty()
                            if (r != null && addrs.isNotEmpty()) {
                                val platform = r.attributes["platform"]?.decodeToString().orEmpty()
                                synchronized(found) { found[n] = LanTarget(n, addrs.map { InetSocketAddress(it, r.port) }, platform) }
                                DiagLog.log("push: found “$n” on the LAN at ${addrs.joinToString { it.hostAddress.orEmpty() }} port ${r.port}")
                                publish()
                                return@launch
                            }
                            DiagLog.log("push: couldn't resolve “$n” (try $attempt)")
                            delay(1_000L * attempt)
                        }
                    } finally {
                        synchronized(pending) { pending.remove(n) }
                    }
                }
            }
            override fun onServiceLost(i: NsdServiceInfo) {
                synchronized(found) { found.remove(i.serviceName) }
                publish()
            }
        }
        trySend(emptyList())
        holdMulticast(true)
        runCatching { nsd.discoverServices(Frames.SERVICE, NsdManager.PROTOCOL_DNS_SD, l) }
            .onFailure { DiagLog.log("push: Bonjour discovery", it); close() }
        awaitClose {
            runCatching { nsd.stopServiceDiscovery(l) }
            holdMulticast(false)
        }
    }

    /** Every address a resolve gave, IPv4 first; IPv6 link-local only with its interface. */
    @Suppress("DEPRECATION")
    private fun addresses(r: NsdServiceInfo): List<InetAddress> {
        val all = if (Build.VERSION.SDK_INT >= 34) r.hostAddresses else listOfNotNull(r.host)
        return all.filter { a -> a !is Inet6Address || !a.isLinkLocalAddress || a.scopeId != 0 || a.scopedInterface != null }
            .distinct().sortedBy { if (it is Inet4Address) 0 else 1 }
    }

    @Suppress("DEPRECATION")
    private suspend fun resolve(i: NsdServiceInfo): NsdServiceInfo? = suspendCancellableCoroutine { k ->
        runCatching {
            nsd.resolveService(i, object : NsdManager.ResolveListener {
                override fun onResolveFailed(s: NsdServiceInfo, code: Int) { if (k.isActive) k.resume(null) }
                override fun onServiceResolved(s: NsdServiceInfo) { if (k.isActive) k.resume(s) }
            })
        }.onFailure { if (k.isActive) k.resume(null) }
    }

    /** This device's IPv4 addresses on Wi-Fi / Ethernet (not the VPN's), for the QR code. */
    /** Whether [a] is one of this device's Wi-Fi / Ethernet addresses (IPv4 or IPv6; not the VPN, not cellular). */
    fun isLanAddress(a: InetAddress): Boolean = runCatching {
        val want = a.address.let { b ->
            // An IPv4 connection on a dual-stack socket may show as ::ffff:a.b.c.d.
            if (b.size == 16 && (0..9).all { b[it].toInt() == 0 } && b[10].toInt() == -1 && b[11].toInt() == -1) b.copyOfRange(12, 16) else b
        }
        val cm = context.getSystemService(ConnectivityManager::class.java)
        @Suppress("DEPRECATION")
        cm.allNetworks.any { n ->
            val caps = cm.getNetworkCapabilities(n) ?: return@any false
            !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) &&
                (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) || caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)) &&
                cm.getLinkProperties(n)?.linkAddresses.orEmpty().any { it.address.address.contentEquals(want) }
        }
    }.getOrDefault(false)

    fun localAddresses(): List<String> = runCatching {
        val cm = context.getSystemService(ConnectivityManager::class.java)
        @Suppress("DEPRECATION")
        cm.allNetworks.mapNotNull { n ->
            val caps = cm.getNetworkCapabilities(n) ?: return@mapNotNull null
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return@mapNotNull null
            if (!caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) && !caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)) return@mapNotNull null
            cm.getLinkProperties(n)
        }.flatMap { lp -> lp.linkAddresses.map { it.address } }
            .filterIsInstance<Inet4Address>().filter { !it.isLoopbackAddress && !it.isLinkLocalAddress }
            .mapNotNull { it.hostAddress }.distinct()
    }.getOrDefault(emptyList())
}
