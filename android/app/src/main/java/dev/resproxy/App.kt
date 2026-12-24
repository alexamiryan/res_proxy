package dev.resproxy

import dev.resproxy.vpn.KeepAliveJob
import dev.resproxy.data.DiagLog
import android.os.Build
import android.app.ActivityManager
import android.app.Application
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import dev.resproxy.data.AccountRepository
import dev.resproxy.data.AppSettings
import dev.resproxy.data.HopKind
import dev.resproxy.data.chain
import dev.resproxy.data.normalizeChains
import dev.resproxy.data.reconcile
import dev.resproxy.data.BackupPayload
import dev.resproxy.data.Profile
import dev.resproxy.data.SecretStore
import dev.resproxy.data.SettingsRepository
import dev.resproxy.data.StatsRepository
import dev.resproxy.data.Provider
import dev.resproxy.data.VpnExit
import dev.resproxy.data.VpnProfile
import dev.resproxy.data.VpnRepository
import dev.resproxy.net.MullvadClient
import dev.resproxy.net.WireGuardConfig
import java.io.IOException
import dev.resproxy.provider.ProviderLocations
import dev.resproxy.reputation.ReputationRepository
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.withLock
import dev.resproxy.provider.keepingFrom
import java.io.File

/** Balances are fetched every 30 min: the 15-min job runs a little early or late, so slightly less here. */
private const val BALANCE_EVERY_MS = 25 * 60 * 1000L
/** After a failed check: sooner, so a fixed token, network or app update shows soon. */
private const val BALANCE_RETRY_MS = 2 * 60 * 1000L

private val Context.dataStore by preferencesDataStore("resproxy")

class AppContainer(context: Context) {
    private val appContext = context.applicationContext
    /** A failed job here (e.g. a write with the disk full) must not end the process: the VPN runs in it. */
    val appScope = CoroutineScope(SupervisorJob() + Dispatchers.IO + kotlinx.coroutines.CoroutineExceptionHandler { _, e ->
        dev.resproxy.data.DiagLog.log("background job failed", e)
    })
    private val secrets = SecretStore()
    val accounts = AccountRepository(context.dataStore, secrets)
    val settings = SettingsRepository(context.dataStore, secrets)
    val stats = StatsRepository(context.dataStore)
    val vpn = VpnRepository(context.dataStore, secrets)
    val tailnetSecrets = dev.resproxy.data.TailnetRepository(context.dataStore, secrets)
    /** This install's tailnet node (runs inside the tunnel service). */
    val tailnet = dev.resproxy.vpn.TailnetController(context.applicationContext, settings, tailnetSecrets)
    val mullvad = MullvadClient(File(context.filesDir, "mullvad_relays.json"))
    /** Config push: the accept window, LAN listener and pushes waiting for the user. */
    val push = dev.resproxy.push.PushHub(context.applicationContext, appScope) { tailnet.joined.value }
    val latency = dev.resproxy.net.LatencyProbe()
    val reputation = ReputationRepository(settings)
    private val locationCatalogs = Provider.entries.associateWith {
        ProviderLocations(it, File(context.filesDir, "${it.name.lowercase()}_locations.json"))
    }
    val balances = dev.resproxy.data.BalanceRepository(context.dataStore)

    fun locations(provider: Provider): ProviderLocations = locationCatalogs.getValue(provider)
    /** Completes once stored data has been migrated to the current schema. */
    val ready = CompletableDeferred<Unit>()

    /**
     * Snapshot for export; connection state is left out so the target starts disconnected. [shareMullvadDevice]
     * includes this install's Mullvad device so the importing side reuses it (see [BackupPayload.mullvadDevice]).
     */
    suspend fun exportBackup(shareMullvadDevice: Boolean = false) = BackupPayload(
        createdAt = System.currentTimeMillis(),
        settings = settings.current().copy(wasConnected = false, sessionId = ""),
        accounts = accounts.all().values.toList(),
        apiKeys = settings.currentKeys(),
        vpnProfiles = vpn.profiles(),
        mullvadNumber = vpn.mullvad()?.number.orEmpty(),
        mullvadDevice = if (shareMullvadDevice) vpn.mullvad()?.device else null,
    )

    /**
     * Replaces accounts, settings, API keys and the VPN chain with [b]. Runs in [appScope] so it
     * completes even if the calling screen goes away (saving accounts swaps the first-run UI out).
     * Accounts are written last for the same reason. The one place that replaces secrets that can't be read.
     */
    suspend fun importBackup(b: BackupPayload) = appScope.async {
        // Backups from before VPN profiles carry a single `chain`.
        val legacy = b.chain?.takeIf { b.vpnProfiles.isEmpty() && it.config.isNotBlank() }?.let { VpnProfile(name = it.name, config = it.config) }
        vpn.saveProfiles(b.vpnProfiles.ifEmpty { listOfNotNull(legacy) }, overwrite = true)
        // Another number, or none, replaces an account that can't be read.
        if (runCatching { vpn.mullvad() }.isFailure) vpn.saveMullvad(null, overwrite = true)
        setMullvadNumber(b.mullvadNumber)
        b.mullvadDevice?.let { adoptMullvadDevice(b.mullvadNumber, it) }
        settings.setKeys(b.apiKeys, overwrite = true)
        settings.update { cur ->
            val exit = if (legacy != null && b.settings.vpnExit.isEmpty()) VpnExit.imported(legacy.id) else b.settings.vpnExit
            // Older backups: one chain from the legacy fields; then this install's picks go into the active chain.
            val imported = if (b.settings.schema < 4) b.settings.copy(chains = emptyList()).normalizeChains() else b.settings.normalizeChains()
            imported.copy(wasConnected = false, sessionId = "", vpnExit = exit, proxyId = importedProxyId(cur, b)).reconcile(imported)
        }
        accounts.replaceAll(b.accounts, overwrite = true)
        b.accounts.forEach { acc -> locationCatalogs[acc.provider]?.let { appScope.launch { it.refresh(acc, force = true) } } }
        appScope.launch { refreshBalances(force = true) }
    }.await()

    /** What this device sends for [parts] (everything with [full]); see shared/FORMAT.md → Config push. */
    suspend fun buildPush(parts: Set<dev.resproxy.data.PushPart>, full: Boolean): dev.resproxy.data.PushPayload =
        dev.resproxy.data.PushPayload.build(push.deviceName(), exportBackup(false), tailnetSecrets.get().authKey, parts, full)

    /**
     * Applies a push the user accepted. Full: as a backup import (replaces everything, disconnects), keeping this
     * device's tailnet name and switch. Partial: merged part by part, never disconnecting. Runs in [appScope] with
     * accounts written last (as [importBackup]).
     */
    suspend fun applyPush(p: dev.resproxy.data.PushPayload) = appScope.async {
        val parts = p.partSet
        if (p.full) {
            val kept = dev.resproxy.data.PushMerge.fullSettings(p, settings.current())
            dev.resproxy.vpn.TunnelController.disconnect(appContext)
            importBackup(p.backup.copy(settings = kept, mullvadDevice = null))
            if (p.tailnetAuthKey.isNotEmpty()) tailnetSecrets.setAuthKey(p.tailnetAuthKey)
            return@async
        }
        val b = p.backup
        if (dev.resproxy.data.PushPart.VPN in parts) {
            vpn.saveProfiles(dev.resproxy.data.PushMerge.profiles(vpn.profiles(), b.vpnProfiles))
            if (b.mullvadNumber.isNotEmpty()) setMullvadNumber(b.mullvadNumber)
        }
        if (dev.resproxy.data.PushPart.REPUTATION in parts) settings.setKeys(b.apiKeys)
        if (dev.resproxy.data.PushPart.TAILNET in parts && p.tailnetAuthKey.isNotEmpty()) tailnetSecrets.setAuthKey(p.tailnetAuthKey)
        settings.update { cur -> dev.resproxy.data.PushMerge.settings(cur, p) }
        if (dev.resproxy.data.PushPart.PROVIDERS in parts) {
            val merged = dev.resproxy.data.PushMerge.accounts(accounts.all().values.toList(), b.accounts)
            // This device's ISP / mobile pick stays while it still names one of its proxies.
            settings.update { s ->
                val acc = merged.firstOrNull { it.provider == s.provider }
                if (s.proxyId.isEmpty() || acc?.proxies(s.proxyType)?.any { it.id == s.proxyId } == true) s else s.copy(proxyId = "").reconcile(s)
            }
            accounts.replaceAll(merged)
            b.accounts.forEach { acc -> locationCatalogs[acc.provider]?.let { appScope.launch { it.refresh(acc, force = true) } } }
            appScope.launch { refreshBalances(force = true) }
        }
    }.await()

    /**
     * Each device picks its own ISP / mobile IP: an import keeps this install's choice while it still names one of the
     * imported proxies of the imported product.
     */
    private fun importedProxyId(cur: AppSettings, b: BackupPayload): String {
        val acc = b.accounts.lastOrNull { it.provider == b.settings.provider }
        return cur.proxyId.takeIf { id -> acc?.proxies(b.settings.proxyType)?.any { it.id == id } == true } ?: b.settings.proxyId
    }

    /** Keeps this install's Mullvad device when the number is unchanged; a new number logs in again on connect. */
    suspend fun setMullvadNumber(number: String) {
        val n = MullvadClient.normalize(number)
        val cur = vpn.mullvad()
        when {
            n.isEmpty() -> vpn.saveMullvad(null)
            cur?.number != n -> vpn.saveMullvad(dev.resproxy.data.MullvadAccount(number = n))
        }
    }

    /**
     * Uses a Mullvad device shared from another install. This install's own device, if it had another one, is removed
     * from the account so its slot is freed.
     */
    suspend fun adoptMullvadDevice(number: String, device: dev.resproxy.data.MullvadDevice) {
        val n = MullvadClient.normalize(number)
        if (n.isEmpty() || device.privateKey.isBlank()) return
        val cur = vpn.mullvad()?.takeIf { it.number == n }
        cur?.device?.takeIf { it.id != device.id }?.let { old -> runCatching { mullvad.removeDevice(n, old.id) } }
        vpn.saveMullvad(dev.resproxy.data.MullvadAccount(number = n, expiry = cur?.expiry.orEmpty(), device = device))
    }

    /**
     * Checks that this install's Mullvad device still exists. If it was removed (on mullvad.net or by another install)
     * the install is marked signed out. Returns false when removed, null when there's nothing to check or no answer.
     */
    suspend fun verifyMullvadDevice(): Boolean? {
        val acc = vpn.mullvad() ?: return null
        val d = acc.device ?: return null
        val ok = runCatching { mullvad.isDeviceRegistered(acc.number, d.id) }.getOrNull() ?: return null
        if (!ok) vpn.saveMullvad(acc.copy(device = null, signedOut = true))
        return ok
    }

    /** Signs out on this install only: forgets its device key; the device stays on the account for anyone sharing it. */
    suspend fun signOutMullvadHere() {
        vpn.mullvad()?.let { vpn.saveMullvad(it.copy(device = null, signedOut = true)) }
    }

    /** Logs in to Mullvad (registering this install's key if needed) and stores the result. */
    suspend fun mullvadLogin(): dev.resproxy.data.MullvadAccount {
        val cur = vpn.mullvad() ?: throw IOException("Add your Mullvad account number in Settings → VPN")
        val acc = mullvad.login(cur.number, cur.device)
        vpn.saveMullvad(acc)
        return acc
    }

    /**
     * The WireGuard VPN to chain through for [s], or null when chaining is off.
     * Returns a display name and the parsed config; throws with a user-facing message.
     */
    suspend fun resolveVpn(s: AppSettings): Pair<String, WireGuardConfig>? {
        if (!s.chainEnabled) return null
        return when (val e = VpnExit.parse(s.vpnExit)) {
            is VpnExit.Imported -> {
                val p = vpn.profiles().firstOrNull { it.id == e.id } ?: throw IOException("The selected VPN profile was removed")
                p.name to WireGuardConfig.parse(p.config)
            }
            is VpnExit.Mullvad -> {
                val cur = vpn.mullvad()
                if (cur != null && cur.device == null && cur.signedOut) {
                    throw IOException("Signed out of Mullvad on this phone profile. Log in again in Settings → VPN.")
                }
                val acc = cur?.takeIf { it.device != null } ?: mullvadLogin()
                val relays = runCatching { mullvad.refreshRelays() }.getOrElse { err -> mullvad.relays.value.ifEmpty { throw err } }
                val relay = MullvadClient.pick(e.code, relays, vpnSlot()) ?: throw IOException("No Mullvad server matches “${e.code}”")
                "Mullvad ${relay.city} · ${relay.hostname}" to WireGuardConfig.parse(MullvadClient.wgQuick(acc.device!!, relay))
            }
            null -> throw IOException("Choose a VPN server on the home screen")
        }
    }

    // Which of a location's Mullvad servers this install uses: different per phone and per Android user (ANDROID_ID),
    // moved on when another install with the same Mullvad device turns out to be on the same server.
    private val vpnSlotFile = File(context.filesDir, "vpn_slot")
    private val vpnSeed = runCatching {
        android.provider.Settings.Secure.getString(context.contentResolver, android.provider.Settings.Secure.ANDROID_ID)
    }.getOrNull().orEmpty().hashCode()
    @Volatile private var vpnShift = runCatching { vpnSlotFile.readText().trim().toInt() }.getOrDefault(0)

    fun vpnSlot(): Int = Math.floorMod(vpnSeed, 1 shl 20) + vpnShift

    /** Moves this install to another server of the selected Mullvad location; false when there is no other one. */
    suspend fun nextVpnServer(): Boolean {
        val s = settings.current()
        val e = VpnExit.parse(s.vpnExit) as? VpnExit.Mullvad ?: return false
        if (!s.chainEnabled) return false
        val n = MullvadClient.candidates(e.code, mullvad.relays.value).size
        if (n < 2) return false
        vpnShift = Math.floorMod(vpnShift + 1 + (Math.random() * (n - 1)).toInt(), 1 shl 20)
        runCatching { vpnSlotFile.writeText(vpnShift.toString()) }
        return true
    }

    /** Connection spec for the selected provider and proxy type, or null when that isn't set up. */
    suspend fun connectionProfile(sessionId: String? = null): Profile? {
        val s = settings.current()
        val c = s.chain
        if (c.hop(HopKind.PROXY) == null) return Profile.chainOnly(c, s)
        val account = accounts.get(s.provider)?.takeIf { it.ready(s.proxyType) } ?: return null
        return Profile.from(account, s, sessionId ?: s.sessionId)
    }

    private val balanceLock = kotlinx.coroutines.sync.Mutex()

    /**
     * Asks every provider with API access what's left (about every 30 min unless [force]), stores it, updates proxy lists
     * the provider's API reports (mobileproxy.space, IPRoyal order expiries) and notifies low balances once.
     */
    suspend fun refreshBalances(force: Boolean = false, only: Provider? = null) = balanceLock.withLock {
        val now = System.currentTimeMillis()
        val known = balances.current()
        for (a in accounts.accounts.first().values) {
            if (only != null && a.provider != only) continue
            if (!dev.resproxy.provider.Providers.canFetchBalance(a)) continue
            val last = known[a.provider]
            if (!force && last != null && now - last.fetchedAt < (if (last.error != null) BALANCE_RETRY_MS else BALANCE_EVERY_MS)) continue
            val (b, updated) = kotlinx.coroutines.withContext(Dispatchers.IO) { dev.resproxy.provider.Providers.fetch(a, now) }
            balances.save(b.keepingFrom(known[a.provider]))
            accounts.applyFetched(a, updated)
        }
        notifyLowBalances()
    }

    private suspend fun notifyLowBalances() {
        val due = dev.resproxy.provider.Providers.dueAlerts(
            settings.current(), accounts.accounts.first().values, balances.current(), System.currentTimeMillis(),
        )
        val sent = balances.notified()
        val nm = appContext.getSystemService(android.app.NotificationManager::class.java)
        for (a in due) {
            if (a.key in sent) continue
            val n = android.app.Notification.Builder(appContext, App.CHANNEL_BALANCE)
                .setSmallIcon(R.drawable.ic_shield).setContentTitle(a.title).setContentText(a.text)
                .setContentIntent(android.app.PendingIntent.getActivity(appContext, 7,
                    android.content.Intent(appContext, MainActivity::class.java), android.app.PendingIntent.FLAG_IMMUTABLE))
                .setAutoCancel(true).build()
            runCatching { nm.notify(1000 + (a.key.hashCode() and 0xffff), n) }
            DiagLog.log("balance alert: ${a.title} — ${a.text}")
        }
        // Conditions that went away (topped up, renewed) are re-armed.
        balances.setNotified(due.map { it.key }.toSet())
    }
}

class App : Application() {
    lateinit var container: AppContainer
        private set

    override fun onCreate() {
        super.onCreate()
        DiagLog.init(filesDir)
        logProcessStart()
        container = AppContainer(this)
        container.appScope.launch {
            try {
                container.settings.migrate(container.accounts.migrateLegacyProfiles())
                // Leftovers of a removed profile-sync experiment (Android blocks cross-profile traffic).
                dataStore.edit { p -> listOf("sync_code", "sync_stamp", "sync_known").forEach { p.remove(stringPreferencesKey(it)) } }
                container.vpn.migrateLegacyChain()?.let { id ->
                    container.settings.update { if (it.vpnExit.isEmpty()) it.copy(vpnExit = VpnExit.imported(id)) else it }
                }
            } finally {
                container.ready.complete(Unit)
            }
        }
        val nm = getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(NotificationChannel(CHANNEL_VPN, "VPN status", NotificationManager.IMPORTANCE_LOW))
        nm.createNotificationChannel(NotificationChannel(CHANNEL_ALERTS, "IP reputation alerts", NotificationManager.IMPORTANCE_DEFAULT))
        nm.createNotificationChannel(NotificationChannel(CHANNEL_BALANCE, "Low balance", NotificationManager.IMPORTANCE_DEFAULT))
        nm.createNotificationChannel(NotificationChannel(CHANNEL_SHARES, "Chains from your devices", NotificationManager.IMPORTANCE_DEFAULT))
        KeepAliveJob.schedule(this)
    }

    private fun exitReason(r: Int) = when (r) {
        1 -> "exited by itself"; 2 -> "killed (signal)"; 3 -> "killed for low memory"; 4 -> "crashed"; 5 -> "native crash"
        6 -> "not responding (ANR)"; 7 -> "failed to start"; 8 -> "permission change"; 9 -> "excessive resource use"
        10 -> "user request"; 11 -> "user (profile) stopped"; 12 -> "dependency died"; 13 -> "other"; 14 -> "frozen"
        15 -> "package state change"; 16 -> "app updated"
        else -> "reason $r"
    }

    /** Why the previous process ended (killed for memory, crashed, user stopped, updated…): the first question after a drop. */
    private fun logProcessStart() {
        val last = if (Build.VERSION.SDK_INT >= 30) {
            runCatching {
                getSystemService(ActivityManager::class.java).getHistoricalProcessExitReasons(packageName, 0, 1).firstOrNull()
            }.getOrNull()
        } else null
        DiagLog.log(
            "process started" + (last?.let {
                " — previous one ended ${java.text.SimpleDateFormat("MM-dd HH:mm:ss", java.util.Locale.US).format(java.util.Date(it.timestamp))}: " +
                    exitReason(it.reason) + (it.description?.takeIf { d -> d.isNotBlank() }?.let { d -> " ($d)" } ?: "")
            } ?: ""),
        )
    }

    companion object {
        const val CHANNEL_VPN = "vpn"
        const val CHANNEL_ALERTS = "alerts"
        const val CHANNEL_BALANCE = "balance"
        const val CHANNEL_SHARES = "shares"
    }
}

val Context.container: AppContainer get() = (applicationContext as App).container
