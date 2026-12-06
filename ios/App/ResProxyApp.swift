import ResProxyCore
import SwiftUI

@main
struct ResProxyApp: App {
    @StateObject private var model = AppModel()
    @Environment(\.scenePhase) private var phase

    var body: some Scene {
        WindowGroup {
            RootView()
                .environmentObject(model)
                .onChange(of: phase) { p in
                    if p == .active {
                        model.reload()
                        model.startPolling()
                        Task { await model.refreshBalances(force: false) }
                        Task { await model.reconcileLight() }
                    } else {
                        model.stopPolling()
                    }
                }
        }
    }
}

struct RootView: View {
    @EnvironmentObject var model: AppModel

    var body: some View {
        // First run shows the welcome card inline on Home, like Android.
        NavigationStack { start }
            .tint(Brand.green)
            // resproxy://chain?d=… links and files (.conf, proxy lists) opened with the app.
            .onOpenURL { url in
                // resproxy://open (the widget) only opens the app.
                if url.scheme?.lowercased() == "resproxy" && url.host?.lowercased() != "chain" { return }
                model.incoming = AppModel.importText(url)
            }
            .sheet(item: $model.incoming) { i in
                NavigationStack {
                    ImportView(initial: i)
                        .toolbar { ToolbarItem(placement: .confirmationAction) { Button("Done") { model.incoming = nil } } }
                }
                .tint(Brand.green)
            }
    }

    @ViewBuilder var start: some View {
        #if DEBUG
        // Simulator screenshots: RP_SCREEN opens a page directly.
        switch ProcessInfo.processInfo.environment["RP_SCREEN"] ?? "" {
        case "settings": SettingsView()
        case "vpn": VpnSettingsView()
        case "protection": ProtectionView()
        case "reputation": ReputationView()
        case "advanced": AdvancedView()
        case "backup": BackupView()
        case "account": AccountView(provider: .GEONODE)
        case "providers": ProvidersView()
        case "proxypicker": ProxyPicker { _ in }
        case "vpnpicker": VpnPicker()
        case "exitpicker": ExitNodePicker()
        case "dns": DnsSettingsView()
        case "rules": NavigationStack { RulesView() }
        case "share": ShareChainView(chain: model.settings.chain)
        case "import": ImportView(initial: IncomingImport(text: ProcessInfo.processInfo.environment["RP_IMPORT"] ?? ""))
        case "tailnet", "tailnetsetup": TailnetView()
        default: HomeView()
        }
        #else
        HomeView()
        #endif
    }
}
