package dev.resproxy.vpn

import android.content.Context
import android.net.VpnService
import dev.resproxy.container
import dev.resproxy.data.DiagLog
import dev.resproxy.data.HopKind
import dev.resproxy.data.chain
import dev.resproxy.data.Location
import dev.resproxy.data.VpnExit
import dev.resproxy.net.Tailnet
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.isActive
import dev.resproxy.data.Provider
import dev.resproxy.provider.LocationCatalog
import dev.resproxy.provider.Place
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.json.*

/** In-process bridge: no exported Android component and no local management socket. */
internal class ControlRpc(private val context: Context) {
    private val json = Json

    /** Follows `tailnet.controlRpc`: off (the default) = listener closed once and no polling at all. */
    suspend fun run() {
        val c = context.container
        c.ready.await()
        c.settings.settings.map { it.tailnet.controlRpc }.distinctUntilChanged().collectLatest { enabled ->
            runCatching { Tailnet.setControlEnabled(enabled) }
            if (enabled) poll()
        }
    }

    private suspend fun poll() {
        val c = context.container
        var acknowledged = ""
        var result = ""
        // The location catalog last handed to the node: published again when it changes or a new node runs.
        var publishedLocations = ""
        while (currentCoroutineContext().isActive) {
            try {
                if (!Tailnet.running) publishedLocations = ""
                // A node that (re)started has the RPC off: switch it on again.
                Tailnet.setControlEnabled(true)
                if (Tailnet.running) {
                    val s = c.settings.current()
                    val st = TunnelState.status.value
                    val snapshot = buildJsonObject {
                        put("apiVersion", 1)
                        put("timestamp", System.currentTimeMillis())
                        put("desiredProxyOn", s.wasConnected)
                        put("phase", st.phase.name)
                        put("trafficBlocked", st.trafficBlocked)
                        put("exitIp", st.exitIp?.let(::JsonPrimitive) ?: JsonNull)
                        put("verdict", st.report?.verdict?.name ?: "UNKNOWN")
                        put("checking", st.checking)
                        put("provider", s.provider.name)
                        put("connectedAt", st.connectedAt)
                        put("chainEnabled", s.chainEnabled)
                        put("vpnExit", s.vpnExit)
                        put("location", buildJsonObject {
                            put("country", s.location.country); put("state", s.location.state); put("city", s.location.city)
                        })
                        // IDs only: never serialize profiles (they contain private keys).
                        put("vpnProfiles", buildJsonArray {
                            c.vpn.profiles().forEach { add(buildJsonObject { put("id", it.id) }) }
                        })
                        put("mullvadExits", buildJsonArray {
                            c.mullvad.relays.value.flatMap { listOf(it.hostname, it.location, it.location.substringBefore('-')) }
                                .distinct().sorted().forEach { add(JsonPrimitive("mullvad:$it")) }
                        })
                        put("tailnetState", c.tailnet.ui.value.status?.state ?: "Starting")
                    }.toString()
                    val catalog = runCatching { c.locations(s.provider).also { it.load() }.catalog.value }.getOrNull()
                    val locationsKey = catalog?.let { "${s.provider.name}:${it.source}:${it.fetchedAt}:${it.countries.size}" } ?: "${s.provider.name}:none"
                    if (locationsKey != publishedLocations) {
                        Tailnet.controlLocations(locationsJson(s.provider, catalog))
                        publishedLocations = locationsKey
                    }
                    val next = Tailnet.controlExchange(snapshot, acknowledged, result)
                    acknowledged = ""; result = ""
                    if (next.isNotEmpty()) {
                        val op = json.parseToJsonElement(next).jsonObject
                        acknowledged = op.getValue("id").jsonPrimitive.content
                        val command = op.getValue("command").jsonPrimitive.content
                        try {
                            result = execute(command, op.getValue("body").jsonObject)
                        } catch (e: CancellationException) { throw e }
                        catch (_: Exception) { result = "dispatch_failed" }
                        // Only allowlisted command names and fixed error codes, no bodies or credentials.
                        DiagLog.log("control: client=${op.getValue("client").jsonPrimitive.content} request=$acknowledged $command ${result.ifEmpty { "dispatched" }}")
                    }
                }
            } catch (e: CancellationException) { throw e }
            catch (_: Exception) { /* A control failure must never reconnect or crash the VPN. */ }
            delay(250)
        }
    }

    /** The catalog as `/v1/locations` serves it: codes and names only (public provider data, no account or credential). */
    private fun locationsJson(provider: Provider, catalog: LocationCatalog?): String = buildJsonObject {
        put("provider", provider.name)
        put("source", catalog?.source?.name ?: "NONE")
        put("fetchedAt", catalog?.fetchedAt ?: 0L)
        put("countries", json.encodeToJsonElement(ListSerializer(Place.serializer()), catalog?.countries.orEmpty()))
    }.toString()

    private suspend fun execute(command: String, body: JsonObject): String {
        val c = context.container
        val s = c.settings.current()
        if (!s.tailnet.controlRpc) return "revoked"
        val hasProxy = s.chain.hop(HopKind.PROXY) != null
        fun value(key: String) = body[key]?.jsonPrimitive?.content.orEmpty()
        when (command) {
            "connect" -> {
                if (VpnService.prepare(context) != null) return "vpn_permission_required"
                // As Home: only a chain that ends in a proxy needs the provider's account.
                if (hasProxy && c.accounts.get(s.provider)?.ready(s.proxyType) != true) return "account_required"
                if (!s.wasConnected) TunnelController.connect(context)
            }
            "disconnect" -> {
                // Unlike the UI helper, also honor disconnect during retry/transition states.
                if (s.wasConnected || TunnelState.status.value.isActive) {
                    androidx.core.content.ContextCompat.startForegroundService(context,
                        android.content.Intent(context, ProxyVpnService::class.java).setAction(ProxyVpnService.ACTION_DISCONNECT))
                }
            }
            "rotate", "recheck" -> {
                if (TunnelState.status.value.phase != Phase.CONNECTED) return "not_connected"
                if (command == "rotate") TunnelController.rotate(context) else TunnelController.recheck(context)
            }
            "location" -> {
                if (!hasProxy) return "no_proxy"
                val country = value("country"); val state = value("state"); val city = value("city")
                if (country.isNotEmpty() && !country.matches(Regex("[a-z]{2}"))) return "invalid_location"
                if (listOf(state, city).any { !it.matches(Regex("[a-z0-9_-]{0,128}")) }) return "invalid_location"
                if (country.isEmpty() && (state.isNotEmpty() || city.isNotEmpty())) return "invalid_location"
                c.settings.update { it.copy(location = Location(country = country, state = state, city = city)).restoreSession() }
                TunnelController.applyLocation(context)
            }
            "vpn" -> {
                val exit = value("exit")
                // A VPN after a tailnet exit node isn't supported by the chain engine.
                if (exit.isNotEmpty() && s.chain.hop(HopKind.EXIT) != null) return "unsupported_chain"
                if (exit.isNotEmpty()) {
                    when (val parsed = VpnExit.parse(exit)) {
                        is VpnExit.Imported -> if (c.vpn.profiles().none { it.id == parsed.id }) return "unknown_vpn"
                        is VpnExit.Mullvad -> {
                            if (!parsed.code.matches(Regex("[a-z0-9-]{2,64}"))) return "unknown_vpn"
                            val account = c.vpn.mullvad()
                            if (account == null || account.signedOut) return "mullvad_login_required"
                            val relays = c.mullvad.relays.value
                            if (relays.isEmpty()) return "vpn_catalog_unavailable"
                            if (relays.none { it.hostname == parsed.code || it.location == parsed.code || it.location.substringBefore('-') == parsed.code }) return "unknown_vpn"
                        }
                        null -> return "unknown_vpn"
                    }
                }
                c.settings.update { it.copy(chainEnabled = exit.isNotEmpty(), vpnExit = exit) }
            }
            else -> return "unknown_command"
        }
        return ""
    }
}
