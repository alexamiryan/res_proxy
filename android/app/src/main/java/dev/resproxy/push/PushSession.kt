package dev.resproxy.push

import dev.resproxy.data.DiagLog
import dev.resproxy.data.PushKeys
import dev.resproxy.data.PushPayload
import dev.resproxy.data.PushQr
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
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
import java.security.MessageDigest
import java.security.SecureRandom

/**
 * Config push sessions (shared/FORMAT.md → LAN transport, QR pairing, Bluetooth transport): JSON lines over any byte
 * stream ([PushLink]: a TCP socket or a Bluetooth L2CAP channel). Either an ephemeral X25519 exchange with the sender's
 * key committed first and a 6-digit code the user types on the sender, or (QR pairing) one frame encrypted to the
 * window key the sender scanned. Never log payloads, keys or codes.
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

    /**
     * One line, bounded in size and in total time ([limitMs] for the whole line, not per byte: a peer dripping a byte
     * every 14 s mustn't hold the single session for the whole window, J6); throws on EOF.
     */
    fun read(input: InputStream, limitMs: Int = STEP_MS): JsonObject {
        val deadline = System.currentTimeMillis() + limitMs
        val buf = ByteArrayOutputStream()
        while (true) {
            val b = input.read()
            if (b < 0) throw IOException("The other device closed the connection")
            if (b == '\n'.code) break
            buf.write(b)
            if (buf.size() > MAX_LINE) throw IOException("Too large")
            if (System.currentTimeMillis() > deadline) throw IOException("The other device is too slow")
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

    fun err(m: String) = buildJsonObject { put("t", "error"); put("m", m) }
    val cancel get() = buildJsonObject { put("t", "cancel") }
}

/** A byte stream a session runs over. */
interface PushLink : Closeable {
    val input: InputStream
    val output: OutputStream
    /** Who's on the other end, for the code dialog and logs (an IP address, "Bluetooth"). */
    val peer: String
    /** "LAN" or "Bluetooth" (shown in the preview). */
    val via: String
    /** Fail a read that waits longer than [ms] for data. */
    fun timeout(ms: Int)
}

/**
 * A LAN / Bluetooth sender in a session with us. First it waits for the [code] shown here; once its payload arrived
 * ([confirm]) the user must type the confirm code the sending device shows ([triesLeft], [wrong] after a mistake).
 */
data class LanIncoming(
    val from: String,
    val address: String,
    val code: String,
    val via: String = "LAN",
    val confirm: Boolean = false,
    val triesLeft: Int = PushReceiver.CONFIRM_TRIES,
    val wrong: Boolean = false,
)

/**
 * The window's QR pairing key and secret (memory only; new for each window), and the sender keys it accepted (a
 * captured `qr` frame replayed in the window is refused, K5).
 */
class QrWindow(val keys: PushKeys = PushKeys(), val secret: ByteArray = ByteArray(16).also { SecureRandom().nextBytes(it) }) {
    private val seen = HashSet<String>()

    /** False if [senderPublic] was accepted before in this window. */
    fun accept(senderPublic: ByteArray): Boolean = synchronized(seen) { seen.add(PushKeys.b64(senderPublic)) }
}

/**
 * The receiving end for LAN and Bluetooth: one session at a time, only while the accept window is open. Transports
 * hand their connections to [accept].
 */
class PushReceiver(
    private val scope: CoroutineScope,
    private val name: () -> String,
    /** The window's QR key, null while closed. */
    private val qr: () -> QrWindow?,
    /** The code to show (null = the session ended). */
    private val onCode: (LanIncoming?) -> Unit,
    /** A payload arrived, was decrypted and (code sessions) confirmed: queue it for the user. [peer] = the address. */
    private val onPush: (from: String, via: String, peer: String, payload: PushPayload) -> Unit,
    /** The window is open by the clock: the timer that closes it stands still while the phone sleeps (F7). */
    private val open: () -> Boolean = { true },
    /** Too many sessions got this side's key without delivering anything: the window should close. */
    private val onTooMany: () -> Unit = {},
) {
    /**
     * Sessions that got our key but delivered no valid payload, this window. Each is one guess at a 6-digit code for
     * someone relaying between the sender and us: after [MAX_FAILED] the window closes (shared/FORMAT.md).
     */
    @Volatile private var failed = 0
    @Volatile private var session: PushLink? = null
    private val lock = Any()
    /** What the user typed for the confirm code; [CANCELLED] = gave up. */
    private val typed = java.util.concurrent.LinkedBlockingQueue<String>()

    /** A new window: the guess count starts over. */
    fun reset() { failed = 0 }

    fun accept(link: PushLink) {
        if (!open()) return refuse(link, NOT_ACCEPTING)
        val busy = synchronized(lock) { if (session != null) true else { session = link; false } }
        if (busy) return refuse(link, "Busy with another device, try again in a moment")
        scope.launch(Dispatchers.IO) {
            try { serve(link) } finally {
                synchronized(lock) { if (session === link) session = null }
                onCode(null)
                runCatching { link.close() }
            }
        }
    }

    private fun refuse(link: PushLink, why: String) {
        scope.launch(Dispatchers.IO) { runCatching { link.use { Frames.write(it.output, Frames.err(why)) } } }
    }

    /** The confirm code the user typed (checked by the session). */
    fun confirm(code: String) { typed.offer(code) }

    /** The user dismissed the code: the sender is told and nothing arrives. */
    fun cancelSession() {
        typed.offer(CANCELLED)
        val s = synchronized(lock) { session.also { session = null } } ?: return
        scope.launch(Dispatchers.IO) { runCatching { Frames.write(s.output, Frames.cancel) }; runCatching { s.close() } }
    }

    fun stop() = cancelSession()

    private fun serve(c: PushLink) {
        val input = c.input.buffered()
        val out = c.output
        var counted = false
        try {
            c.timeout(Frames.STEP_MS)
            Frames.write(out, buildJsonObject { put("t", "hello"); put("v", 1); put("name", name()); put("platform", "android") })
            // The first frame may be a whole QR push (up to 1 MiB, slow over Bluetooth).
            val first = Frames.read(input, Frames.DATA_MS)
            with(Frames) {
                if (first.str("t") == "qr") { serveQr(c, first); return }
            }
            val commit = Frames.expect(first, "commit")
            val from = with(Frames) { commit.str("name") }.take(64).ifEmpty { c.peer }
            val keys = PushKeys()
            // From here the sender has a guess at the code: count it until a valid payload arrives.
            failed++
            counted = true
            Frames.write(out, buildJsonObject { put("t", "key"); put("k", PushKeys.b64(keys.public)) })
            val sPub = PushKeys.unb64(with(Frames) { Frames.expect(Frames.read(input), "key").str("k") })
            if (sPub.size != 32 || !MessageDigest.isEqual(PushKeys.commit(sPub), PushKeys.unb64(with(Frames) { commit.str("c") }))) {
                Frames.write(out, Frames.err("Key didn't match its commitment"))
                return
            }
            typed.clear()
            onCode(LanIncoming(from, c.peer, PushKeys.code(keys.public, sPub), c.via))
            c.timeout(Frames.DATA_MS)
            val data = Frames.expect(Frames.read(input, Frames.DATA_MS), "data")
            val key = PushKeys.key(keys.shared(sPub), keys.public, sPub)
            val plain = runCatching {
                with(Frames) { PushKeys.open(key, PushKeys.unb64(data.str("iv")), PushKeys.unb64(data.str("d"))) }
            }.getOrElse { Frames.write(out, Frames.err("Couldn't decrypt it")); return }
            val payload = runCatching { PushPayload.decode(plain.decodeToString()) }
                .getOrElse { Frames.write(out, Frames.err("Not a ResProxy config")); return }
            // The first code only protects the sender; a rogue sender computes it for its own session. The confirm
            // code goes from the real sender's screen to ours through the user (shared/FORMAT.md → LAN transport, A8).
            val why = awaitConfirm(LanIncoming(from, c.peer, "", c.via, confirm = true), PushKeys.confirm(keys.public, sPub))
            if (why != null) {
                Frames.write(out, Frames.err(why))
                DiagLog.log("push: ${c.via} session from ${c.peer} not confirmed: $why")
                return
            }
            failed--
            counted = false
            Frames.write(out, buildJsonObject { put("t", "ok") })
            DiagLog.log("push: received from $from over ${c.via}")
            onPush(payload.from.ifEmpty { from }, c.via, c.peer, payload)
        } catch (e: Exception) {
            DiagLog.log("push: ${c.via} session from ${c.peer} ended: ${e.message ?: e.javaClass.simpleName}")
        } finally {
            if (counted && failed >= MAX_FAILED) {
                DiagLog.log("push: $failed sessions ended without a config; no longer accepting")
                onTooMany()
            }
        }
    }

    /**
     * Waits for the user to type [want] (3 tries, [CONFIRM_MS] in all). Null = confirmed, else why not (cancelled,
     * wrong three times, timed out).
     */
    private fun awaitConfirm(shown: LanIncoming, want: String): String? {
        val deadline = System.currentTimeMillis() + CONFIRM_MS
        var tries = 0
        onCode(shown)
        while (true) {
            val left = deadline - System.currentTimeMillis()
            if (left <= 0) return "Not confirmed in time"
            val t = typed.poll(left, java.util.concurrent.TimeUnit.MILLISECONDS) ?: return "Not confirmed in time"
            if (t == CANCELLED) return "Cancelled on the other device"
            if (t.filter(Char::isDigit) == want) return null
            tries++
            if (tries >= CONFIRM_TRIES) return "Wrong confirm code"
            onCode(shown.copy(triesLeft = CONFIRM_TRIES - tries, wrong = true))
        }
    }

    /** QR pairing: one frame encrypted to the window key. A wrong one isn't a guess (128-bit secret). */
    private fun serveQr(c: PushLink, f: JsonObject) {
        val w = qr()?.takeIf { open() } ?: run { Frames.write(c.output, Frames.err(NOT_ACCEPTING)); return }
        var sender = ByteArray(0)
        val plain = runCatching {
            with(Frames) {
                val sPub = PushKeys.unb64(f.str("k")).also { require(it.size == 32) }
                sender = sPub
                val key = PushKeys.qrKey(w.keys.shared(sPub), w.secret, w.keys.public, sPub)
                PushKeys.open(key, PushKeys.unb64(f.str("iv")), PushKeys.unb64(f.str("d")))
            }
        }.getOrElse {
            Frames.write(c.output, Frames.err("Couldn't decrypt it: scan the QR code shown now"))
            DiagLog.log("push: a QR session over ${c.via} didn't decrypt (old QR code?)")
            return
        }
        val payload = runCatching { PushPayload.decode(plain.decodeToString()) }
            .getOrElse { Frames.write(c.output, Frames.err("Not a ResProxy config")); return }
        if (!w.accept(sender)) {
            Frames.write(c.output, Frames.err("Already received"))
            DiagLog.log("push: a QR session over ${c.via} repeated an earlier one; refused")
            return
        }
        Frames.write(c.output, buildJsonObject { put("t", "ok") })
        DiagLog.log("push: received from ${payload.from.ifEmpty { c.peer }} over ${c.via} (QR)")
        onPush(payload.from.ifEmpty { c.peer }, c.via, c.peer, payload)
    }

    companion object {
        const val MAX_FAILED = 5
        const val CONFIRM_TRIES = 3
        /** Within the sender's 3 minutes of waiting for the answer. */
        const val CONFIRM_MS = 170_000L
        private const val CANCELLED = "\u0000cancel"
        private const val NOT_ACCEPTING = "Not accepting configs any more"
    }
}

/** The sending end of one code session: [open] up to the code, then [send] once the user typed it. */
class PushClient private constructor(private val link: PushLink) : Closeable {
    private val input = link.input.buffered()
    private val out = link.output
    private lateinit var keys: PushKeys
    private lateinit var rPub: ByteArray
    /** The code the receiver shows. */
    lateinit var code: String
        private set
    /** The code to show here while sending: the receiver's user types it there before the config is accepted. */
    lateinit var confirmCode: String
        private set
    var receiverName: String = ""
        private set

    companion object {
        /** Runs the handshake up to the code over [link] (closed if it fails). */
        suspend fun open(link: PushLink, myName: String): PushClient = withContext(Dispatchers.IO) {
            try {
                link.timeout(Frames.STEP_MS)
                PushClient(link).also { it.handshake(myName) }
            } catch (e: Exception) {
                runCatching { link.close() }
                throw e
            }
        }

        /** QR pairing: sends [payload] encrypted to the scanned window key; null when it arrived, else why not. Closes [link]. */
        suspend fun sendQr(link: PushLink, qr: PushQr, payload: String): String? = withContext(Dispatchers.IO) {
            link.use { l ->
                runCatching {
                    l.timeout(Frames.STEP_MS)
                    val input = l.input.buffered()
                    Frames.expect(Frames.read(input), "hello")
                    val keys = PushKeys()
                    val iv = ByteArray(12).also { SecureRandom().nextBytes(it) }
                    val key = PushKeys.qrKey(keys.shared(qr.key), qr.secret, qr.key, keys.public)
                    val d = PushKeys.seal(key, iv, payload.toByteArray(Charsets.UTF_8))
                    Frames.write(l.output, buildJsonObject {
                        put("t", "qr"); put("k", PushKeys.b64(keys.public)); put("iv", PushKeys.b64(iv)); put("d", PushKeys.b64(d))
                    })
                    // A big payload over Bluetooth takes a while to arrive and decrypt.
                    l.timeout(Frames.DATA_MS)
                    Frames.expect(Frames.read(input, Frames.DATA_MS), "ok")
                    null
                }.getOrElse { it.message ?: "Couldn't send it" }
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
        confirmCode = PushKeys.confirm(rPub, keys.public)
        // The user takes a while to read and type the code.
        link.timeout(Frames.DATA_MS)
    }

    /** Sends [payload] if [typed] is the receiver's code; returns null when it arrived, else why not. */
    suspend fun send(typed: String, payload: String): String? = withContext(Dispatchers.IO) {
        if (typed.filter(Char::isDigit) != code) {
            runCatching { Frames.write(out, Frames.cancel) }
            return@withContext "That isn't the code shown on $receiverName. Nothing was sent; try again."
        }
        runCatching {
            val iv = ByteArray(12).also { SecureRandom().nextBytes(it) }
            val key = PushKeys.key(keys.shared(rPub), rPub, keys.public)
            val d = PushKeys.seal(key, iv, payload.toByteArray(Charsets.UTF_8))
            Frames.write(out, buildJsonObject { put("t", "data"); put("iv", PushKeys.b64(iv)); put("d", PushKeys.b64(d)) })
            // The receiver's user now types [confirmCode] there.
            link.timeout(Frames.DATA_MS)
            Frames.expect(Frames.read(input, Frames.DATA_MS), "ok")
            null
        }.getOrElse { it.message ?: "Couldn't send it" }
    }

    fun cancel() {
        runCatching { Frames.write(out, Frames.cancel) }
        close()
    }

    override fun close() { runCatching { link.close() } }
}
