package dev.resproxy

import android.Manifest
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.runtime.getValue
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.produceState
import androidx.core.content.ContextCompat
import androidx.lifecycle.lifecycleScope
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.rememberNavController
import dev.resproxy.data.Provider
import dev.resproxy.ui.AccountScreen
import dev.resproxy.ui.HomeScreen
import dev.resproxy.ui.ResProxyTheme
import dev.resproxy.ui.SettingsPage
import dev.resproxy.ui.SettingsPageScreen
import dev.resproxy.ui.SettingsScreen
import dev.resproxy.vpn.KeepAlive
import dev.resproxy.vpn.TunnelController
import dev.resproxy.vpn.TunnelState
import kotlinx.coroutines.launch

class MainActivity : ComponentActivity() {

    private val notificationPermission =
        registerForActivityResult(ActivityResultContracts.RequestPermission()) { }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        if (Build.VERSION.SDK_INT >= 33 &&
            ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            notificationPermission.launch(Manifest.permission.POST_NOTIFICATIONS)
        }
        takeIncoming(intent)
        setContent {
            ResProxyTheme {
                val ready by produceState(false) { container.ready.await(); value = true }
                if (!ready) return@ResProxyTheme
                val nav = rememberNavController()
                val incoming by dev.resproxy.ui.IncomingImport.text.collectAsState()
                LaunchedEffect(incoming) {
                    if (incoming != null && nav.currentBackStackEntry?.arguments?.getString("page") != SettingsPage.IMPORT.name) {
                        nav.navigate("settings/${SettingsPage.IMPORT.name}")
                    }
                }
                val pairing by dev.resproxy.ui.IncomingPushLink.qr.collectAsState()
                LaunchedEffect(pairing) {
                    if (pairing != null && nav.currentBackStackEntry?.arguments?.getString("page") != SettingsPage.PUSH.name) {
                        nav.navigate("settings/${SettingsPage.PUSH.name}")
                    }
                }
                NavHost(nav, startDestination = "home") {
                    composable("home") {
                        HomeScreen(
                            onSettings = { nav.navigate("settings") },
                            onAccount = { p -> nav.navigate("account/${p.name}") },
                            onVpnSettings = { nav.navigate("settings/${SettingsPage.VPN.name}") },
                            onTailnetSettings = { nav.navigate("settings/${SettingsPage.TAILNET.name}") },
                        )
                    }
                    composable("account/{provider}") { entry ->
                        val provider = Provider.valueOf(entry.arguments?.getString("provider") ?: Provider.IPROYAL.name)
                        AccountScreen(provider, canGoBack = true) {
                            nav.popBackStack()
                        }
                    }
                    composable("settings") {
                        SettingsScreen(
                            onBack = { nav.popBackStack() },
                            onAccount = { p -> nav.navigate("account/${p.name}") },
                            onPage = { page -> nav.navigate("settings/${page.name}") },
                        )
                    }
                    composable("settings/{page}") { entry ->
                        val page = SettingsPage.valueOf(entry.arguments?.getString("page") ?: SettingsPage.VPN.name)
                        SettingsPageScreen(page, onBack = { nav.popBackStack() }, onPage = { p -> nav.navigate("settings/${p.name}") })
                    }
                }
                // Config pushes from other devices: a LAN sender's code, then the preview (Apply / Discard).
                dev.resproxy.ui.PushDialogs()
            }
        }
    }

    override fun onNewIntent(intent: android.content.Intent) {
        super.onNewIntent(intent)
        takeIncoming(intent)
    }

    /** A resproxy://chain link (camera app, browser, messenger): the Import page shows it. A resproxy://push link (a
     *  pairing QR code): the Push page sends to it. */
    private fun takeIncoming(intent: android.content.Intent?) {
        val data = intent?.data ?: return
        if (data.scheme != "resproxy") return
        when (data.host) {
            "chain" -> dev.resproxy.ui.IncomingImport.text.value = data.toString()
            "push" -> dev.resproxy.data.PushQr.parse(data.toString())?.let { dev.resproxy.ui.IncomingPushLink.qr.value = it }
        }
    }

    /** Opening the app (or coming back to it) restarts the tunnel if the user had it on and it isn't running. */
    override fun onResume() {
        super.onResume()
        restoreConnection()
    }

    private fun restoreConnection() = lifecycleScope.launch {
        KeepAlive.ensureRunning(this@MainActivity, "app opened")
    }
}
