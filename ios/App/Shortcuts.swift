// Shortcuts and Siri phrases (the intents themselves are in Shared/Intents.swift, also used by the widget).

import AppIntents
import ResProxyCore

/// New IP from Shortcuts asks twice, like every other New IP in the app; kept IPs (ISP by default) say so.
struct NewIpIntent: AppIntent {
    static var title: LocalizedStringResource = "Get a new ResProxy IP"
    static var description = IntentDescription("A new exit IP on the active chain's proxy (asks first).")

    @MainActor func perform() async throws -> some IntentResult & ProvidesDialog {
        let s = SharedStore.shared.settings()
        guard s.chain.hop(.PROXY) != nil else { return .result(dialog: "The active chain doesn't end in a proxy: its IP can't be changed here.") }
        guard VpnSwitch.shared.proxyActive else { return .result(dialog: "ResProxy isn't connected.") }
        if s.ipLocked {
            try await requestConfirmation(result: .result(dialog: "This proxy is set to keep its IP. Change it anyway?"))
        } else {
            try await requestConfirmation(result: .result(dialog: "Get a new IP? Open connections drop."))
        }
        try await requestConfirmation(result: .result(dialog: "Sure? The current IP can't be got back."))
        _ = await VpnSwitch.shared.send(TunnelMessage(.rotate))
        return .result(dialog: "Getting a new IP…")
    }
}

struct ResProxyShortcuts: AppShortcutsProvider {
    static var appShortcuts: [AppShortcut] {
        AppShortcut(intent: ConnectIntent(), phrases: ["Turn on \(.applicationName)", "Connect \(.applicationName)"],
                    shortTitle: "Turn on", systemImageName: "power")
        AppShortcut(intent: DisconnectIntent(), phrases: ["Turn off \(.applicationName)", "Disconnect \(.applicationName)"],
                    shortTitle: "Turn off", systemImageName: "power.circle")
        AppShortcut(intent: PauseIntent(), phrases: ["Pause \(.applicationName)"], shortTitle: "Pause", systemImageName: "pause.circle")
        AppShortcut(intent: SwitchChainIntent(), phrases: ["Use \(\.$chain) in \(.applicationName)", "Switch \(.applicationName) chain"],
                    shortTitle: "Use chain", systemImageName: "point.3.connected.trianglepath.dotted")
        AppShortcut(intent: NewIpIntent(), phrases: ["New IP in \(.applicationName)"], shortTitle: "New IP", systemImageName: "arrow.triangle.2.circlepath")
    }
}
