// App Intents shared by the app (Shortcuts, Siri) and the widget extension (widget buttons, the Control Center
// control). They are LiveActivityIntents so iOS runs them in the app's process, which owns the VPN configuration;
// VpnSwitch also works from the widget's own process if iOS runs them there.
// Provider accounts live in the Keychain, which the widget can't read: the tunnel reports a missing account itself.

import AppIntents
import ResProxyCore

struct ChainEntity: AppEntity {
    static var typeDisplayRepresentation: TypeDisplayRepresentation = "Chain"
    static var defaultQuery = ChainQuery()
    var id: String
    var name: String
    var displayRepresentation: DisplayRepresentation { DisplayRepresentation(title: "\(name)") }

    init(_ c: Chain) { id = c.id; name = c.name.isEmpty ? "Unnamed" : c.name }
}

struct ChainQuery: EntityQuery {
    func entities(for identifiers: [String]) async throws -> [ChainEntity] {
        SharedStore.shared.settings().chains.filter { identifiers.contains($0.id) }.map(ChainEntity.init)
    }
    func suggestedEntities() async throws -> [ChainEntity] { SharedStore.shared.settings().chains.map(ChainEntity.init) }
}

struct ConnectIntent: AppIntent, LiveActivityIntent {
    static var title: LocalizedStringResource = "Turn on ResProxy"
    static var description = IntentDescription("Connects through the active chain (ends a pause).")

    @MainActor func perform() async throws -> some IntentResult {
        try await VpnSwitch.shared.connect(allowCreate: false)
        return .result()
    }
}

struct DisconnectIntent: AppIntent, LiveActivityIntent {
    static var title: LocalizedStringResource = "Turn off ResProxy"
    /// From the lock screen it needs the iPhone unlocked: turning protection off (or routing elsewhere) mustn't be one
    /// tap for whoever holds the locked phone (audit K6). Turning on stays allowed (ConnectIntent).
    static var authenticationPolicy: IntentAuthenticationPolicy = .requiresAuthentication
    static var description = IntentDescription("Turns ResProxy off, the tailnet included.")

    @MainActor func perform() async throws -> some IntentResult {
        await VpnSwitch.shared.disconnect()
        return .result()
    }
}

/// The Control Center toggle and the widget's power button.
struct SetProxyIntent: SetValueIntent, LiveActivityIntent {
    static var title: LocalizedStringResource = "Turn ResProxy on or off"
    /// From the lock screen it needs the iPhone unlocked: turning protection off (or routing elsewhere) mustn't be one
    /// tap for whoever holds the locked phone (audit K6). Turning on stays allowed (ConnectIntent).
    static var authenticationPolicy: IntentAuthenticationPolicy = .requiresAuthentication
    @Parameter(title: "On") var value: Bool

    init() {}
    init(_ on: Bool) { value = on }

    @MainActor func perform() async throws -> some IntentResult {
        if value { try await VpnSwitch.shared.connect(allowCreate: false) } else { await VpnSwitch.shared.disconnect() }
        return .result()
    }
}

struct PauseIntent: AppIntent, LiveActivityIntent {
    static var title: LocalizedStringResource = "Pause ResProxy"
    /// From the lock screen it needs the iPhone unlocked: turning protection off (or routing elsewhere) mustn't be one
    /// tap for whoever holds the locked phone (audit K6). Turning on stays allowed (ConnectIntent).
    static var authenticationPolicy: IntentAuthenticationPolicy = .requiresAuthentication
    static var description = IntentDescription("Turns the proxy off for a while: apps use your real IP until it comes back by itself.")
    @Parameter(title: "Minutes", default: 15, inclusiveRange: (1, 1440)) var minutes: Int

    init() {}
    init(minutes: Int) { self.minutes = minutes }

    static var parameterSummary: some ParameterSummary { Summary("Pause ResProxy for \(\.$minutes) minutes") }

    @MainActor func perform() async throws -> some IntentResult {
        try await VpnSwitch.shared.pause(minutes: minutes)
        return .result()
    }
}

struct SwitchChainIntent: AppIntent, LiveActivityIntent {
    static var title: LocalizedStringResource = "Use a ResProxy chain"
    /// From the lock screen it needs the iPhone unlocked: turning protection off (or routing elsewhere) mustn't be one
    /// tap for whoever holds the locked phone (audit K6). Turning on stays allowed (ConnectIntent).
    static var authenticationPolicy: IntentAuthenticationPolicy = .requiresAuthentication
    static var description = IntentDescription("Makes a saved chain the active one. A running tunnel switches to it.")
    @Parameter(title: "Chain") var chain: ChainEntity

    init() {}
    init(chain: ChainEntity) { self.chain = chain }

    static var parameterSummary: some ParameterSummary { Summary("Use \(\.$chain)") }

    @MainActor func perform() async throws -> some IntentResult {
        await VpnSwitch.shared.selectChain(chain.id)
        return .result()
    }
}
