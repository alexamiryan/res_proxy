package dev.resproxy.push

import android.Manifest
import android.annotation.SuppressLint
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothGatt
import android.bluetooth.BluetoothGattCallback
import android.bluetooth.BluetoothGattCharacteristic
import android.bluetooth.BluetoothGattServer
import android.bluetooth.BluetoothGattServerCallback
import android.bluetooth.BluetoothGattService
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothProfile
import android.bluetooth.BluetoothServerSocket
import android.bluetooth.BluetoothSocket
import android.bluetooth.le.AdvertiseCallback
import android.bluetooth.le.AdvertiseData
import android.bluetooth.le.AdvertiseSettings
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanFilter
import android.bluetooth.le.ScanResult
import android.bluetooth.le.ScanSettings
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.os.ParcelUuid
import androidx.core.content.ContextCompat
import dev.resproxy.data.DiagLog
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.channels.awaitClose
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.callbackFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.util.UUID
import kotlin.coroutines.resume

/**
 * Config push over Bluetooth LE (shared/FORMAT.md → Bluetooth transport): the receiver advertises a service whose one
 * characteristic tells its name and L2CAP PSM; the session runs over an insecure L2CAP channel (the frames bring
 * their own encryption). Needs Android 10 (L2CAP CoC) and the Bluetooth permissions.
 */
object PushBle {
    val SERVICE: UUID = UUID.fromString("5c2a7f30-6d1e-4b8a-9f3c-2e7d1a4b9c01")
    val INFO: UUID = UUID.fromString("5c2a7f30-6d1e-4b8a-9f3c-2e7d1a4b9c02")

    fun supported(ctx: Context): Boolean =
        Build.VERSION.SDK_INT >= 29 && ctx.packageManager.hasSystemFeature(PackageManager.FEATURE_BLUETOOTH_LE)

    fun adapter(ctx: Context): BluetoothAdapter? = ctx.getSystemService(BluetoothManager::class.java)?.adapter

    fun enabled(ctx: Context): Boolean = runCatching { adapter(ctx)?.isEnabled == true }.getOrDefault(false)

    /** Runtime permissions the receiving side needs (advertise + GATT server + L2CAP). */
    val receivePermissions: Array<String> get() =
        if (Build.VERSION.SDK_INT >= 31) arrayOf(Manifest.permission.BLUETOOTH_ADVERTISE, Manifest.permission.BLUETOOTH_CONNECT) else emptyArray()

    /** Runtime permissions the sending side needs (scan + connect). Android 10–11 scan only with location. */
    val sendPermissions: Array<String> get() =
        if (Build.VERSION.SDK_INT >= 31) arrayOf(Manifest.permission.BLUETOOTH_SCAN, Manifest.permission.BLUETOOTH_CONNECT)
        else arrayOf(Manifest.permission.ACCESS_FINE_LOCATION)

    fun missing(ctx: Context, perms: Array<String>): List<String> =
        perms.filter { ContextCompat.checkSelfPermission(ctx, it) != PackageManager.PERMISSION_GRANTED }
}

/**
 * A session over an L2CAP channel. Bluetooth sockets have no read timeout: a watchdog closes the socket when a read
 * waits longer than the timeout for data, like a TCP socket's soTimeout.
 */
class BleLink(private val socket: BluetoothSocket, scope: CoroutineScope, override val peer: String) : PushLink {
    @Volatile private var timeoutMs = Frames.STEP_MS
    @Volatile private var waitingSince = 0L
    private val watchdog: Job = scope.launch(Dispatchers.IO) {
        while (isActive) {
            delay(1_000)
            val since = waitingSince
            if (since > 0 && System.currentTimeMillis() - since > timeoutMs) {
                DiagLog.log("push: Bluetooth session timed out")
                close()
                break
            }
        }
    }
    private val raw = socket.inputStream
    override val input: InputStream = object : InputStream() {
        override fun read(): Int {
            waitingSince = System.currentTimeMillis()
            try { return raw.read() } finally { waitingSince = 0 }
        }
        override fun read(b: ByteArray, off: Int, len: Int): Int {
            waitingSince = System.currentTimeMillis()
            try { return raw.read(b, off, len) } finally { waitingSince = 0 }
        }
        override fun available(): Int = raw.available()
    }
    override val output: OutputStream = socket.outputStream
    override val via = "Bluetooth"
    override fun timeout(ms: Int) { timeoutMs = ms }
    override fun close() {
        watchdog.cancel()
        runCatching { socket.close() }
    }
}

/** The receiving side: L2CAP listener, GATT server with the info characteristic, and the advert. */
@SuppressLint("MissingPermission")
class PushBleReceiver(
    private val ctx: Context,
    private val scope: CoroutineScope,
    private val receiver: PushReceiver,
    /** This device's name and the window's BLE id (shared/FORMAT.md → QR pairing). */
    private val info: () -> Pair<String, String>,
) {
    private var server: BluetoothServerSocket? = null
    private var gatt: BluetoothGattServer? = null
    private var advertising: AdvertiseCallback? = null
    private var acceptJob: Job? = null
    private val _state = MutableStateFlow<String?>(null)
    /** Null while advertising, else why it isn't (shown under Accept configs). */
    val state: StateFlow<String?> = _state.asStateFlow()
    val running: Boolean get() = server != null

    /** Starts if Bluetooth is usable; else [state] says why not. */
    fun start() {
        if (server != null) return
        if (!PushBle.supported(ctx)) { _state.value = "Bluetooth needs Android 10 or later"; return }
        if (PushBle.missing(ctx, PushBle.receivePermissions).isNotEmpty()) { _state.value = "Bluetooth: allow Nearby devices for ResProxy"; return }
        val adapter = PushBle.adapter(ctx)
        if (adapter == null || !adapter.isEnabled) { _state.value = "Bluetooth is off"; return }
        val advertiser = adapter.bluetoothLeAdvertiser ?: run { _state.value = "This phone can't advertise over Bluetooth"; return }
        try {
            val s = adapter.listenUsingInsecureL2capChannel()
            server = s
            val psm = s.psm
            val (name, id) = info()
            val value = buildJsonObject { put("v", 1); put("name", name); put("platform", "android"); put("psm", psm); put("i", id) }
                .toString().toByteArray(Charsets.UTF_8)
            gatt = ctx.getSystemService(BluetoothManager::class.java).openGattServer(ctx, object : BluetoothGattServerCallback() {
                override fun onCharacteristicReadRequest(device: BluetoothDevice, requestId: Int, offset: Int, c: BluetoothGattCharacteristic) {
                    val g = gatt ?: return
                    if (c.uuid != PushBle.INFO || offset > value.size) {
                        g.sendResponse(device, requestId, BluetoothGatt.GATT_INVALID_OFFSET, offset, null)
                    } else {
                        g.sendResponse(device, requestId, BluetoothGatt.GATT_SUCCESS, offset, value.copyOfRange(offset, value.size))
                    }
                }
            })?.apply {
                val svc = BluetoothGattService(PushBle.SERVICE, BluetoothGattService.SERVICE_TYPE_PRIMARY)
                svc.addCharacteristic(BluetoothGattCharacteristic(PushBle.INFO, BluetoothGattCharacteristic.PROPERTY_READ, BluetoothGattCharacteristic.PERMISSION_READ))
                addService(svc)
            }
            val cb = object : AdvertiseCallback() {
                override fun onStartSuccess(settingsInEffect: AdvertiseSettings) {
                    _state.value = null
                    DiagLog.log("push: advertising over Bluetooth (PSM $psm)")
                }
                override fun onStartFailure(errorCode: Int) {
                    _state.value = "Couldn't advertise over Bluetooth ($errorCode)"
                    DiagLog.log("push: Bluetooth advertising failed ($errorCode)")
                }
            }
            advertiser.startAdvertising(
                AdvertiseSettings.Builder().setConnectable(true).setTimeout(0)
                    .setAdvertiseMode(AdvertiseSettings.ADVERTISE_MODE_LOW_LATENCY)
                    .setTxPowerLevel(AdvertiseSettings.ADVERTISE_TX_POWER_HIGH).build(),
                AdvertiseData.Builder().setIncludeDeviceName(false).addServiceUuid(ParcelUuid(PushBle.SERVICE)).build(),
                cb,
            )
            advertising = cb
            acceptJob = scope.launch(Dispatchers.IO) {
                while (isActive) {
                    val c = runCatching { s.accept() }.getOrNull() ?: break
                    val who = runCatching { c.remoteDevice?.address }.getOrNull() ?: "Bluetooth"
                    receiver.accept(BleLink(c, scope, who))
                }
            }
        } catch (e: Exception) {
            DiagLog.log("push: Bluetooth", e)
            _state.value = "Couldn't use Bluetooth: ${e.message ?: e.javaClass.simpleName}"
            stop()
        }
    }

    fun stop() {
        advertising?.let { cb -> runCatching { PushBle.adapter(ctx)?.bluetoothLeAdvertiser?.stopAdvertising(cb) } }
        advertising = null
        runCatching { gatt?.close() }
        gatt = null
        runCatching { server?.close() }
        server = null
        acceptJob?.cancel()
        acceptJob = null
    }
}

/** A receiver found over Bluetooth. */
data class BleTarget(val name: String, val platform: String, val psm: Int, val id: String, val device: BluetoothDevice)

/** The sending side: finds receivers and opens their L2CAP channel. */
@SuppressLint("MissingPermission")
class PushBleScanner(private val ctx: Context) {
    private val gattLock = Mutex()

    /** Usable now (supported, permitted, on). */
    fun ready(): Boolean =
        PushBle.supported(ctx) && PushBle.missing(ctx, PushBle.sendPermissions).isEmpty() && PushBle.enabled(ctx)

    /** Receivers in range while collected; each emission is the whole current list. */
    fun discover(): Flow<List<BleTarget>> = callbackFlow {
        trySend(emptyList())
        val scanner = if (ready()) PushBle.adapter(ctx)?.bluetoothLeScanner else null
        if (scanner == null) { awaitClose {}; return@callbackFlow }
        val found = linkedMapOf<String, BleTarget>()
        val asked = mutableSetOf<String>()
        val cb = object : ScanCallback() {
            override fun onScanResult(callbackType: Int, result: ScanResult) {
                val dev = result.device ?: return
                val addr = dev.address ?: return
                synchronized(asked) { if (!asked.add(addr)) return }
                launch(Dispatchers.IO) {
                    val t = readInfo(dev)
                    if (t == null) { synchronized(asked) { asked.remove(addr) }; return@launch }
                    synchronized(found) { found[addr] = t }
                    DiagLog.log("push: found “${t.name}” over Bluetooth")
                    trySend(synchronized(found) { found.values.distinctBy { it.id + it.name }.toList() })
                }
            }
            override fun onScanFailed(errorCode: Int) { DiagLog.log("push: Bluetooth scan failed ($errorCode)") }
        }
        runCatching {
            scanner.startScan(
                listOf(ScanFilter.Builder().setServiceUuid(ParcelUuid(PushBle.SERVICE)).build()),
                ScanSettings.Builder().setScanMode(ScanSettings.SCAN_MODE_LOW_LATENCY).build(),
                cb,
            )
            DiagLog.log("push: looking for devices over Bluetooth")
        }.onFailure { DiagLog.log("push: Bluetooth scan", it) }
        awaitClose { runCatching { scanner.stopScan(cb) } }
    }

    /** The receiver advertising [id] (a QR code's), within [timeoutMs]. */
    suspend fun find(id: String, timeoutMs: Long = 15_000): BleTarget? =
        withTimeoutOrNull(timeoutMs) { discover().first { l -> l.any { it.id == id } }.first { it.id == id } }

    /** Opens the target's L2CAP channel (a few seconds). */
    suspend fun connect(t: BleTarget, scope: CoroutineScope): BleLink = withContext(Dispatchers.IO) {
        // Discovery competes with the connection for the radio.
        runCatching { PushBle.adapter(ctx)?.cancelDiscovery() }
        var last: Exception? = null
        repeat(2) { attempt ->
            val s = t.device.createInsecureL2capChannel(t.psm)
            try {
                s.connect()
                return@withContext BleLink(s, scope, t.name)
            } catch (e: Exception) {
                runCatching { s.close() }
                DiagLog.log("push: Bluetooth connection to “${t.name}” failed (try ${attempt + 1}): ${e.message ?: e.javaClass.simpleName}")
                last = e
                delay(700)
            }
        }
        throw IOException("Couldn't connect over Bluetooth (${last?.message ?: "no answer"}). Keep both devices close and try again.")
    }

    /** Connects to [dev]'s GATT, reads the info characteristic, disconnects. Null if it isn't a receiver. */
    private suspend fun readInfo(dev: BluetoothDevice): BleTarget? = gattLock.withLock {
        withTimeoutOrNull(10_000) {
            var gatt: BluetoothGatt? = null
            try {
                suspendCancellableCoroutine<ByteArray?> { k ->
                    fun done(v: ByteArray?) { if (k.isActive) k.resume(v) }
                    val cb = object : BluetoothGattCallback() {
                        override fun onConnectionStateChange(g: BluetoothGatt, status: Int, newState: Int) {
                            if (newState == BluetoothProfile.STATE_CONNECTED) { if (!g.discoverServices()) done(null) }
                            else if (newState == BluetoothProfile.STATE_DISCONNECTED) done(null)
                        }
                        override fun onServicesDiscovered(g: BluetoothGatt, status: Int) {
                            val c = g.getService(PushBle.SERVICE)?.getCharacteristic(PushBle.INFO)
                            if (c == null || !g.readCharacteristic(c)) done(null)
                        }
                        override fun onCharacteristicRead(g: BluetoothGatt, c: BluetoothGattCharacteristic, value: ByteArray, status: Int) {
                            done(if (status == BluetoothGatt.GATT_SUCCESS) value else null)
                        }
                        @Deprecated("Before Android 13")
                        @Suppress("DEPRECATION")
                        override fun onCharacteristicRead(g: BluetoothGatt, c: BluetoothGattCharacteristic, status: Int) {
                            if (Build.VERSION.SDK_INT < 33) done(if (status == BluetoothGatt.GATT_SUCCESS) c.value else null)
                        }
                    }
                    gatt = dev.connectGatt(ctx, false, cb, BluetoothDevice.TRANSPORT_LE)
                    if (gatt == null) done(null)
                    k.invokeOnCancellation { runCatching { gatt?.close() } }
                }
            } finally {
                runCatching { gatt?.disconnect() }
                runCatching { gatt?.close() }
            }
        }?.let { parse(it, dev) }
    }

    private fun parse(v: ByteArray, dev: BluetoothDevice): BleTarget? = runCatching {
        val o = Json.parseToJsonElement(v.decodeToString()).jsonObject
        val psm = o["psm"]?.jsonPrimitive?.intOrNull ?: return null
        BleTarget(
            name = o["name"]?.jsonPrimitive?.content.orEmpty().take(64).ifEmpty { "Nearby device" },
            platform = o["platform"]?.jsonPrimitive?.content.orEmpty(),
            psm = psm, id = o["i"]?.jsonPrimitive?.content.orEmpty(), device = dev,
        )
    }.getOrNull()
}
