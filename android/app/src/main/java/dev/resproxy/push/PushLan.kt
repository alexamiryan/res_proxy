package dev.resproxy.push

import android.content.Context
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
import dev.resproxy.data.DiagLog
import dev.resproxy.data.PushKeys
import dev.resproxy.data.PushPayload
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.channels.awaitClose
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.callbackFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.put
import java.io.ByteArrayOutputStream
import java.io.Closeable
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.security.MessageDigest
import java.security.SecureRandom
import kotlin.coroutines.resume

/**
 * Config push over the LAN (shared/FORMAT.md → LAN transport): JSON lines, an ephemeral X25519 exchange with the
 * sender's key committed first, a 6-digit code the user types on the sender, then the payload under AES-GCM. Never
 * log payloads or keys.
 */
internal object Frames {
    const val PORT = 47332
    const val SERVICE = "_resproxy._tcp."
    const val STEP_MS = 15_000
    const val DATA_MS = 180_000
    private const val MAX_LINE = PushPayload.MAX_BYTES * 2

    fun write(out: OutputStream, o: JsonObject) {
        out.write((o.toString() + "\n").toByteArray(Charsets.UTF_8))
        out.flush()
    }

    /** One line, bounded; throws on EOF. */
    fun read(input: InputStream): JsonObject {
        val buf = ByteArrayOutputStream()
        while (true) {
            val b = input.read()
            if (b < 0) throw IOException("The other device closed the connection")
            if (b == '\n'.code) break
            buf.write(b)
            if (buf.size() > MAX_LINE) throw IOException("Too large")
        }
        val o = Json.parseToJsonElement(buf.toString(Charsets.UTF_8.name())).jsonObject
        when (o.str("t")) {
            "cancel" -> throw IOException("Cancelled on the other device")
            "error" -> throw IOException(o.str("m").ifEmpty { "The other device refused it" })
        }
        return o
    }

    fun JsonObject.str(k: String): String = (this[k] as? JsonPrimitive)?.contentOrNull.orEmpty()

    fun expect(o: JsonObject, t: String): JsonObject {
        if (o.str("t") != t) throw IOException("The other device answered something unexpected")
        return o
    }
}

/** A LAN sender waiting for the code shown here. */
data class LanIncoming(val from: String, val address: String, val code: String)

/** The receiving end: one session at a time, only while the accept window is open. */
class PushLanServer(
    private val scope: CoroutineScope,
    private val name: () -> String,
    /** The code to show (null = the session ended). */
    private val onCode: (LanIncoming?) -> Unit,
    /** A payload arrived and was decrypted: queue it for the user. */
    private val onPush: (from: String, payload: PushPayload) -> Unit,
    /** Too many sessions got this side's key without delivering anything: the window should close. */
    private val onTooMany: () -> Unit = {},
) {
    /**
     * Sessions that got our key but delivered no valid payload, this window. Each is one guess at a 6-digit code for
     * someone relaying between the sender and us: after [MAX_FAILED] the listener stops (shared/FORMAT.md).
     */
    @Volatile private var failed = 0
    private var server: ServerSocket? = null
    private var job: Job? = null
    @Volatile private var session: Socket? = null

    val port: Int get() = server?.localPort ?: 0

    fun start(): Int {
        server?.let { return it.localPort }
        val s = runCatching { ServerSocket().apply { reuseAddress = true; bind(InetSocketAddress(Frames.PORT)) } }
            .getOrElse { ServerSocket(0) }
        server = s
        failed = 0
        job = scope.launch(Dispatchers.IO) {
            while (true) {
                val c = runCatching { s.accept() }.getOrNull() ?: break
                if (session != null) {
                    runCatching { c.use { Frames.write(it.getOutputStream(), err("Busy with another device, try again in a moment")) } }
                    continue
                }
                session = c
                launch {
                    try { serve(c) } finally { session = null; onCode(null); runCatching { c.close() } }
                }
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
        cancelSession()
    }

    /** The user dismissed the code: the sender is told and nothing arrives. */
    fun cancelSession() {
        session?.let { s -> runCatching { Frames.write(s.getOutputStream(), buildJsonObject { put("t", "cancel") }) }; runCatching { s.close() } }
        session = null
    }

    private fun err(m: String) = buildJsonObject { put("t", "error"); put("m", m) }

    private fun serve(c: Socket) {
        val input = c.getInputStream().buffered()
        val out = c.getOutputStream()
        val addr = c.inetAddress?.hostAddress.orEmpty()
        try {
            c.soTimeout = Frames.STEP_MS
            Frames.write(out, buildJsonObject { put("t", "hello"); put("v", 1); put("name", name()); put("platform", "android") })
            val commit = Frames.expect(Frames.read(input), "commit")
            val from = with(Frames) { commit.str("name") }.take(64).ifEmpty { addr }
            val keys = PushKeys()
            // From here the sender has a guess at the code: count it until a valid payload arrives.
            failed++
            Frames.write(out, buildJsonObject { put("t", "key"); put("k", PushKeys.b64(keys.public)) })
            val sPub = PushKeys.unb64(with(Frames) { Frames.expect(Frames.read(input), "key").str("k") })
            if (sPub.size != 32 || !MessageDigest.isEqual(PushKeys.commit(sPub), PushKeys.unb64(with(Frames) { commit.str("c") }))) {
                Frames.write(out, err("Key didn't match its commitment"))
                return
            }
            onCode(LanIncoming(from, addr, PushKeys.code(keys.public, sPub)))
            c.soTimeout = Frames.DATA_MS
            val data = Frames.expect(Frames.read(input), "data")
            val key = PushKeys.key(keys.shared(sPub), keys.public, sPub)
            val plain = runCatching {
                with(Frames) { PushKeys.open(key, PushKeys.unb64(data.str("iv")), PushKeys.unb64(data.str("d"))) }
            }.getOrElse { Frames.write(out, err("Couldn't decrypt it")); return }
            val payload = runCatching { PushPayload.decode(plain.decodeToString()) }
                .getOrElse { Frames.write(out, err("Not a ResProxy config")); return }
            failed--
            Frames.write(out, buildJsonObject { put("t", "ok") })
            DiagLog.log("push: received from $from on the LAN")
            onPush(payload.from.ifEmpty { from }, payload)
        } catch (e: Exception) {
            DiagLog.log("push: LAN session from $addr ended: ${e.message ?: e.javaClass.simpleName}")
        } finally {
            if (failed >= MAX_FAILED) {
                DiagLog.log("push: $failed LAN sessions ended without a config; no longer accepting")
                onTooMany()
            }
        }
    }

    companion object {
        const val MAX_FAILED = 5
    }
}

/** The sending end of one LAN session: [open] up to the code, then [send] once the user typed it. */
class PushLanClient private constructor(private val socket: Socket) : Closeable {
    private val input = socket.getInputStream().buffered()
    private val out = socket.getOutputStream()
    private lateinit var keys: PushKeys
    private lateinit var rPub: ByteArray
    /** The code the receiver shows. */
    lateinit var code: String
        private set
    var receiverName: String = ""
        private set

    companion object {
        suspend fun open(host: InetAddress, port: Int, myName: String): PushLanClient = withContext(Dispatchers.IO) {
            val s = Socket()
            try {
                s.connect(InetSocketAddress(host, port), Frames.STEP_MS)
                s.soTimeout = Frames.STEP_MS
                PushLanClient(s).also { it.handshake(myName) }
            } catch (e: Exception) {
                runCatching { s.close() }
                throw e
            }
        }
    }

    private fun handshake(myName: String) {
        val hello = Frames.expect(Frames.read(input), "hello")
        receiverName = with(Frames) { hello.str("name") }
        keys = PushKeys()
        Frames.write(out, buildJsonObject { put("t", "commit"); put("c", PushKeys.b64(PushKeys.commit(keys.public))); put("name", myName) })
        rPub = PushKeys.unb64(with(Frames) { Frames.expect(Frames.read(input), "key").str("k") })
        if (rPub.size != 32) throw IOException("Bad key from the other device")
        Frames.write(out, buildJsonObject { put("t", "key"); put("k", PushKeys.b64(keys.public)) })
        code = PushKeys.code(rPub, keys.public)
    }

    /** Sends [payload] if [typed] is the receiver's code; returns null when it arrived, else why not. */
    suspend fun send(typed: String, payload: String): String? = withContext(Dispatchers.IO) {
        if (typed.filter(Char::isDigit) != code) {
            runCatching { Frames.write(out, buildJsonObject { put("t", "cancel") }) }
            return@withContext "That isn't the code shown on $receiverName. Nothing was sent; try again."
        }
        runCatching {
            val iv = ByteArray(12).also { SecureRandom().nextBytes(it) }
            val key = PushKeys.key(keys.shared(rPub), rPub, keys.public)
            val d = PushKeys.seal(key, iv, payload.toByteArray(Charsets.UTF_8))
            Frames.write(out, buildJsonObject { put("t", "data"); put("iv", PushKeys.b64(iv)); put("d", PushKeys.b64(d)) })
            socket.soTimeout = Frames.STEP_MS
            Frames.expect(Frames.read(input), "ok")
            null
        }.getOrElse { it.message ?: "Couldn't send it" }
    }

    fun cancel() {
        runCatching { Frames.write(out, buildJsonObject { put("t", "cancel") }) }
        close()
    }

    override fun close() { runCatching { socket.close() } }
}

/** A device on the LAN with its push window open (from Bonjour / NSD). */
data class LanTarget(val name: String, val host: InetAddress, val port: Int, val platform: String)

/** Bonjour advertising and discovery through NSD. */
class PushNsd(context: Context) {
    private val nsd = context.getSystemService(NsdManager::class.java)
    private var reg: NsdManager.RegistrationListener? = null
    /** Our own instance name as NSD settled it (a clash gets " (2)"): left out of discovery. */
    @Volatile var ownName: String? = null
        private set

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
            override fun onServiceRegistered(i: NsdServiceInfo) { ownName = i.serviceName }
            override fun onRegistrationFailed(i: NsdServiceInfo, code: Int) { DiagLog.log("push: Bonjour registration failed ($code)") }
            override fun onServiceUnregistered(i: NsdServiceInfo) {}
            override fun onUnregistrationFailed(i: NsdServiceInfo, code: Int) {}
        }
        runCatching { nsd.registerService(info, NsdManager.PROTOCOL_DNS_SD, l); reg = l }
            .onFailure { DiagLog.log("push: Bonjour", it) }
    }

    fun unregister() {
        reg?.let { runCatching { nsd.unregisterService(it) } }
        reg = null
        ownName = null
    }

    private val resolveLock = Mutex()

    /** Devices advertising `_resproxy._tcp` while collected; each emission is the whole current list. */
    fun discover(): Flow<List<LanTarget>> = callbackFlow {
        val found = linkedMapOf<String, LanTarget>()
        val l = object : NsdManager.DiscoveryListener {
            override fun onDiscoveryStarted(t: String) {}
            override fun onDiscoveryStopped(t: String) {}
            override fun onStartDiscoveryFailed(t: String, code: Int) { DiagLog.log("push: Bonjour discovery failed ($code)") }
            override fun onStopDiscoveryFailed(t: String, code: Int) {}
            override fun onServiceFound(i: NsdServiceInfo) {
                if (i.serviceName == ownName) return
                launch {
                    val r = resolveLock.withLock { resolve(i) } ?: return@launch
                    val host = r.host ?: return@launch
                    val platform = r.attributes["platform"]?.decodeToString().orEmpty()
                    synchronized(found) { found[i.serviceName] = LanTarget(i.serviceName, host, r.port, platform) }
                    trySend(synchronized(found) { found.values.toList() })
                }
            }
            override fun onServiceLost(i: NsdServiceInfo) {
                synchronized(found) { found.remove(i.serviceName) }
                trySend(synchronized(found) { found.values.toList() })
            }
        }
        trySend(emptyList())
        runCatching { nsd.discoverServices(Frames.SERVICE, NsdManager.PROTOCOL_DNS_SD, l) }
            .onFailure { DiagLog.log("push: Bonjour discovery", it); close() }
        awaitClose { runCatching { nsd.stopServiceDiscovery(l) } }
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
}
