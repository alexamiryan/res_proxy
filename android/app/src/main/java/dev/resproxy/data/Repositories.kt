package dev.resproxy.data

import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.stringPreferencesKey
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.mapNotNull
import kotlinx.serialization.Serializable
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.builtins.MapSerializer
import kotlinx.serialization.builtins.serializer
import kotlinx.serialization.json.Json

internal val json = Json { ignoreUnknownKeys = true; encodeDefaults = true }

/**
 * For the UI: [read]'s value, [none] while the secrets can't be read. The tunnel and every save use the suspend reads
 * instead, which throw [SecretsUnreadableException].
 */
private inline fun <T> orNone(none: T, read: () -> T): T = try {
    read()
} catch (_: SecretsUnreadableException) {
    none
}

/**
 * Provider accounts, stored as one Keystore-encrypted JSON blob. Saves refuse ([SecretsUnreadableException]) to
 * overwrite accounts that can't be read.
 */
class AccountRepository(private val store: DataStore<Preferences>, private val secrets: SecretStore) {

    private val mapSerializer = MapSerializer(Provider.serializer(), Account.serializer())

    /** For the UI: empty while the accounts can't be read. */
    val accounts: Flow<Map<Provider, Account>> = store.data.map { orNone(emptyMap()) { decode(it) } }

    fun account(provider: Provider): Flow<Account?> = accounts.map { it[provider] }

    suspend fun all(): Map<Provider, Account> = decode(store.data.first())
    suspend fun get(provider: Provider): Account? = all()[provider]

    suspend fun save(account: Account) {
        store.edit { prefs ->
            val m = decode(prefs) + (account.provider to account)
            prefs[KEY] = secrets.encrypt(json.encodeToString(mapSerializer, m))
        }
    }

    suspend fun remove(provider: Provider) {
        store.edit { prefs -> prefs[KEY] = secrets.encrypt(json.encodeToString(mapSerializer, decode(prefs) - provider)) }
    }

    /**
     * Puts what the provider's API changed in the proxies ([fetched], from [asked]) into the account as it is now, in
     * one edit. Nothing when the account is gone, another login or token was saved meanwhile, or it can't be read.
     */
    suspend fun applyFetched(asked: Account, fetched: Account) {
        if (fetched.proxies == asked.proxies) return
        try {
            store.edit { prefs ->
                val all = decode(prefs)
                val cur = all[asked.provider] ?: return@edit
                if (cur.copy(proxies = emptyList()) != asked.copy(proxies = emptyList())) return@edit
                val proxies = dev.resproxy.provider.Providers.applyFetched(cur.proxies, asked.proxies, fetched.proxies)
                if (proxies != cur.proxies) prefs[KEY] = secrets.encrypt(json.encodeToString(mapSerializer, all + (cur.provider to cur.copy(proxies = proxies))))
            }
        } catch (_: SecretsUnreadableException) {
            // Next time; callers run where nothing catches it.
        }
    }

    /** Replaces all accounts; [overwrite] (backup import): also ones that can't be read. */
    suspend fun replaceAll(accounts: List<Account>, overwrite: Boolean = false) {
        store.edit { prefs ->
            if (!overwrite) decode(prefs)
            prefs[KEY] = secrets.encrypt(json.encodeToString(mapSerializer, accounts.associateBy { it.provider }))
        }
    }

    /** One-time import of credentials saved by the old profile editor; returns that profile's location. */
    suspend fun migrateLegacyProfiles(): Location? {
        var location: Location? = null
        store.edit { prefs ->
            val raw = prefs[LEGACY_PROFILES] ?: return@edit
            val legacy = runCatching { json.decodeFromString(ListSerializer(Profile.serializer()), raw) }.getOrDefault(emptyList())
            // Can't be read now: the old entry stays for the next start (this runs at process start and must not throw).
            val (current, password) = runCatching {
                decode(prefs) to legacy.firstOrNull { it.provider == Provider.IPROYAL && it.username.isNotBlank() }?.let { secrets.decrypt(it.password) }
            }.getOrElse { DiagLog.log("old profiles not moved yet (${it.javaClass.simpleName})"); return@edit }
            val p = legacy.firstOrNull { it.provider == Provider.IPROYAL && it.username.isNotBlank() }
            if (p != null && Provider.IPROYAL !in current) {
                val acc = Account(Provider.IPROYAL, p.username.trim(), password.orEmpty().trim())
                prefs[KEY] = secrets.encrypt(json.encodeToString(mapSerializer, current + (Provider.IPROYAL to acc)))
                val cc = p.country.trim().lowercase()
                location = Location(
                    country = cc, countryName = if (cc.isEmpty()) "" else java.util.Locale("", cc).displayCountry,
                    state = p.state.trim().lowercase().replace(" ", ""), stateName = p.state.trim(),
                    city = p.city.trim().lowercase().replace(" ", ""), cityName = p.city.trim(),
                )
            }
            prefs.remove(LEGACY_PROFILES)
        }
        return location
    }

    private fun decode(prefs: Preferences): Map<Provider, Account> =
        secrets.read("provider accounts", prefs[KEY]) { json.decodeFromString(mapSerializer, it) } ?: emptyMap()

    private companion object {
        val KEY = stringPreferencesKey("accounts")
        val LEGACY_PROFILES = stringPreferencesKey("profiles")
    }
}

class SettingsRepository(private val store: DataStore<Preferences>, private val secrets: SecretStore) {

    val settings: Flow<AppSettings> = store.data.map { prefs -> upgrade(decode(prefs)).normalizeChains() }

    /** Changes of the API keys (the tunnel re-checks then); nothing while they can't be read. */
    val apiKeys: Flow<ApiKeys> = store.data.mapNotNull { prefs -> orNone(null) { decodeKeys(prefs) } }

    suspend fun current(): AppSettings = settings.first()
    suspend fun currentKeys(): ApiKeys = decodeKeys(store.data.first())

    suspend fun update(block: (AppSettings) -> AppSettings) {
        store.edit { prefs ->
            val before = upgrade(decode(prefs)).normalizeChains()
            prefs[SETTINGS] = json.encodeToString(AppSettings.serializer(), block(before).reconcile(before))
        }
    }

    /** Switches provider, remembering each provider's last location. */
    suspend fun switchProvider(to: Provider) = update { s ->
        if (s.provider == to) s
        else s.copy(
            provider = to,
            location = s.savedLocations[to] ?: Location(),
            savedLocations = s.savedLocations + (s.provider to s.location),
        ).restoreSession()
    }

    /** Persists the schema upgrade, adopting [legacyLocation] if no location is set yet. */
    suspend fun migrate(legacyLocation: Location?) = update { s ->
        if (legacyLocation != null && s.location == Location()) s.copy(location = legacyLocation) else s
    }

    /** [overwrite] (backup import): also keys that can't be read. */
    suspend fun setKeys(keys: ApiKeys, overwrite: Boolean = false) {
        store.edit { prefs ->
            if (!overwrite) decodeKeys(prefs)
            prefs[KEYS] = secrets.encrypt(json.encodeToString(ApiKeys.serializer(), keys))
        }
    }

    private fun decodeKeys(prefs: Preferences): ApiKeys =
        secrets.read("reputation API keys", prefs[KEYS]) { json.decodeFromString(ApiKeys.serializer(), it) } ?: ApiKeys()

    private fun decode(prefs: Preferences): AppSettings =
        prefs[SETTINGS]?.let { runCatching { json.decodeFromString(AppSettings.serializer(), it) }.getOrNull() } ?: AppSettings()

    /**
     * Schema 0/1 → 2: new defaults for kill switch, auto-connect and auto-rotate. 2 → 3: max session lifetime.
     * 4 → 5: expiry warnings 5 days ahead.
     */
    internal fun upgrade(s: AppSettings): AppSettings {
        if (s.schema >= AppSettings.SCHEMA) return s
        var u = s
        if (u.schema < 2) u = u.copy(killSwitch = true, autoConnect = true, autoRotate = true, rotateThreshold = Verdict.SUSPICIOUS, maxRotations = 10)
        // The old 24 h default becomes the maximum; a lifetime the user picked themselves is kept.
        if (u.schema < 3 && u.connection.lifetimeMinutes == 1440) u = u.copy(connection = u.connection.copy(lifetimeMinutes = MAX_LIFETIME_MINUTES))
        // 3 → 4: one chain from the legacy fields (normalizeChains builds it from an empty list).
        if (u.schema < 4) u = u.copy(chains = emptyList())
        // The old 3-day default becomes 5; another number the user picked is kept.
        if (u.schema < 5 && u.lowDays == 3) u = u.copy(lowDays = 5)
        return u.copy(schema = AppSettings.SCHEMA)
    }

    private companion object {
        val SETTINGS = stringPreferencesKey("settings")
        val KEYS = stringPreferencesKey("api_keys")
    }
}

/** Imported WireGuard profiles and the Mullvad account, both Keystore-encrypted; saves refuse as [AccountRepository]'s. */
class VpnRepository(private val store: DataStore<Preferences>, private val secrets: SecretStore) {

    private val listSerializer = ListSerializer(VpnProfile.serializer())

    /** For the UI: empty / none while they can't be read. */
    val profiles: Flow<List<VpnProfile>> = store.data.map { orNone(emptyList()) { decodeProfiles(it) } }
    val mullvad: Flow<MullvadAccount?> = store.data.map { orNone(null) { decodeMullvad(it) } }

    suspend fun profiles(): List<VpnProfile> = decodeProfiles(store.data.first())
    suspend fun mullvad(): MullvadAccount? = decodeMullvad(store.data.first())

    private fun decodeProfiles(prefs: Preferences): List<VpnProfile> =
        secrets.read("VPN profiles", prefs[PROFILES]) { json.decodeFromString(listSerializer, it) } ?: emptyList()

    private fun decodeMullvad(prefs: Preferences): MullvadAccount? =
        secrets.read("Mullvad account", prefs[MULLVAD]) { json.decodeFromString(MullvadAccount.serializer(), it) }

    /** [overwrite] (backup import): also profiles that can't be read. */
    suspend fun saveProfiles(list: List<VpnProfile>, overwrite: Boolean = false) = editProfiles(overwrite) { list }

    suspend fun upsert(p: VpnProfile) =
        editProfiles { cur -> if (cur.any { it.id == p.id }) cur.map { if (it.id == p.id) p else it } else cur + p }

    suspend fun remove(id: String) = editProfiles { cur -> cur.filterNot { it.id == id } }

    private suspend fun editProfiles(overwrite: Boolean = false, block: (List<VpnProfile>) -> List<VpnProfile>) {
        store.edit { prefs ->
            val cur = if (overwrite) emptyList() else decodeProfiles(prefs)
            prefs[PROFILES] = secrets.encrypt(json.encodeToString(listSerializer, block(cur)))
        }
    }

    /** [overwrite] (backup import): also an account that can't be read. */
    suspend fun saveMullvad(a: MullvadAccount?, overwrite: Boolean = false) {
        store.edit { prefs ->
            if (!overwrite) decodeMullvad(prefs)
            if (a == null) prefs.remove(MULLVAD) else prefs[MULLVAD] = secrets.encrypt(json.encodeToString(MullvadAccount.serializer(), a))
        }
    }

    /** Moves the pre-profiles single chain config into the profile list; returns its new id. */
    suspend fun migrateLegacyChain(): String? {
        var id: String? = null
        store.edit { prefs ->
            val raw = prefs[LEGACY_CHAIN] ?: return@edit
            // Can't be read now: the old entry stays for the next start (this runs at process start and must not throw).
            val (chain, cur) = runCatching {
                secrets.read("VPN", raw) { json.decodeFromString(VpnChain.serializer(), it) } to decodeProfiles(prefs)
            }.getOrElse { DiagLog.log("old VPN config not moved yet (${it.javaClass.simpleName})"); return@edit }
            if (chain != null && chain.config.isNotBlank()) {
                val p = VpnProfile(name = chain.name, config = chain.config)
                prefs[PROFILES] = secrets.encrypt(json.encodeToString(listSerializer, cur + p))
                id = p.id
            }
            prefs.remove(LEGACY_CHAIN)
        }
        return id
    }

    private companion object {
        val PROFILES = stringPreferencesKey("vpn_profiles")
        val MULLVAD = stringPreferencesKey("mullvad")
        val LEGACY_CHAIN = stringPreferencesKey("vpn_chain")
    }
}

/** Per-install tailnet secrets: [authKey] (optional, for logging in without a browser) and the node state's key. */
@Serializable
data class TailnetSecrets(val authKey: String = "", val stateKey: String = "")

/**
 * Tailnet secrets, Keystore-encrypted. Never in backups: the node key belongs to this install. Unreadable ones are never
 * replaced: a new state key would orphan the node's saved state.
 */
class TailnetRepository(private val store: DataStore<Preferences>, private val secrets: SecretStore) {

    /** The auth key and its changes; null while it can't be read. */
    val authKey: Flow<String?> = store.data.map { orNone(null) { decode(it).authKey } }

    suspend fun get(): TailnetSecrets = decode(store.data.first())

    private fun decode(prefs: Preferences): TailnetSecrets =
        secrets.read("tailnet key", prefs[TAILNET], "use “Remove this phone” in Settings → Tailnet and add it again") { json.decodeFromString(TailnetSecrets.serializer(), it) } ?: TailnetSecrets()

    suspend fun setAuthKey(key: String) = edit { it.copy(authKey = key.trim()) }

    /** The node state's AES key (hex), made on first use. */
    suspend fun stateKey(): String {
        get().stateKey.takeIf { it.length == 64 }?.let { return it }
        val k = ByteArray(32).also { java.security.SecureRandom().nextBytes(it) }.joinToString("") { "%02x".format(it) }
        edit { if (it.stateKey.length == 64) it else it.copy(stateKey = k) }
        return get().stateKey
    }

    /** Forgets the auth key and the state key (the node state can't be decrypted any more: a fresh device). */
    suspend fun clear() = store.edit { it.remove(TAILNET) }

    private suspend fun edit(block: (TailnetSecrets) -> TailnetSecrets) {
        store.edit { prefs ->
            prefs[TAILNET] = secrets.encrypt(json.encodeToString(TailnetSecrets.serializer(), block(decode(prefs))))
        }
    }

    private companion object {
        val TAILNET = stringPreferencesKey("tailnet_secrets")
    }
}

class StatsRepository(private val store: DataStore<Preferences>) {

    private val mapSerializer = MapSerializer(String.serializer(), UsageTotals.serializer())

    val totals: Flow<Map<String, UsageTotals>> = store.data.map { decode(it) }

    suspend fun add(key: String, rx: Long, tx: Long) {
        if (rx == 0L && tx == 0L) return
        store.edit { prefs ->
            val m = decode(prefs).toMutableMap()
            val cur = m[key] ?: UsageTotals()
            m[key] = UsageTotals(cur.rxBytes + rx, cur.txBytes + tx)
            prefs[KEY] = json.encodeToString(mapSerializer, m)
        }
    }

    suspend fun reset(key: String) {
        store.edit { prefs -> prefs[KEY] = json.encodeToString(mapSerializer, decode(prefs) - key) }
    }

    private fun decode(prefs: Preferences): Map<String, UsageTotals> =
        prefs[KEY]?.let { runCatching { json.decodeFromString(mapSerializer, it) }.getOrNull() } ?: emptyMap()

    private companion object {
        val KEY = stringPreferencesKey("usage")
    }
}

/** What each provider last said is left, and which low-balance alerts were already shown. Not secret, not backed up. */
class BalanceRepository(private val store: DataStore<Preferences>) {

    private val mapSerializer = MapSerializer(Provider.serializer(), dev.resproxy.provider.Balance.serializer())
    private val setSerializer = kotlinx.serialization.builtins.SetSerializer(String.serializer())

    val balances: Flow<Map<Provider, dev.resproxy.provider.Balance>> = store.data.map { decode(it) }

    suspend fun current() = balances.first()

    suspend fun save(b: dev.resproxy.provider.Balance) {
        store.edit { prefs -> prefs[KEY] = json.encodeToString(mapSerializer, decode(prefs) + (b.provider to b)) }
    }

    suspend fun remove(p: Provider) {
        store.edit { prefs -> prefs[KEY] = json.encodeToString(mapSerializer, decode(prefs) - p) }
    }

    suspend fun notified(): Set<String> = store.data.first()[NOTIFIED]?.let {
        runCatching { json.decodeFromString(setSerializer, it) }.getOrNull()
    }.orEmpty()

    suspend fun setNotified(keys: Set<String>) {
        store.edit { it[NOTIFIED] = json.encodeToString(setSerializer, keys) }
    }

    private fun decode(prefs: Preferences): Map<Provider, dev.resproxy.provider.Balance> =
        prefs[KEY]?.let { runCatching { json.decodeFromString(mapSerializer, it) }.getOrNull() } ?: emptyMap()

    private companion object {
        val KEY = stringPreferencesKey("balances")
        val NOTIFIED = stringPreferencesKey("balance_notified")
    }
}
