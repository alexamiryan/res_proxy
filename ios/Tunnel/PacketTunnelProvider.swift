import NetworkExtension
import ResProxyCore

/// Entry point iOS starts for the VPN. All work happens in TunnelController.
final class PacketTunnelProvider: NEPacketTunnelProvider {
    private var controllerStorage: TunnelController?
    @MainActor private var controller: TunnelController {
        if let c = controllerStorage { return c }
        let c = TunnelController(provider: self)
        controllerStorage = c
        return c
    }

    override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        Task { @MainActor in
            var done = false
            let finish: (Error?) -> Void = { err in
                if !done { done = true; completionHandler(err) }
            }
            await RunRecord.begin()
            // ResProxy with the active chain (the tailnet runs inside it when the chain has it on).
            await controller.connect(started: finish)
            if !done { done = true; completionHandler(nil) }
        }
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        Task { @MainActor in
            log.info("stop: reason \(reason.rawValue)" + (Self.stopReasons[reason.rawValue].map { " (\($0))" } ?? ""))
            RunRecord.stopped()
            if reason == .userInitiated || reason == .configurationDisabled || reason == .configurationRemoved {
                SharedStore.shared.updateSettings(notify: false) { $0.wasConnected = false }
                SharedStore.shared.setPausedUntil(nil)
            }
            await controller.disconnect()
            // iOS turned it off, not the user in ResProxy: say why the button went grey.
            if reason == .configurationDisabled || reason == .superceded {
                controller.update { $0.message = "iOS turned ResProxy off: another VPN app connected, or ResProxy's VPN was switched off in Settings. Tap to connect again." }
            }
            completionHandler()
        }
    }

    /// NEProviderStopReason names for the log (9 and 11: another VPN configuration took over, or ours was turned off).
    static let stopReasons: [Int: String] = [
        1: "user", 2: "provider failed", 3: "no network", 4: "unrecoverable network change", 5: "provider disabled",
        7: "configuration failed", 8: "idle", 9: "configuration disabled", 10: "configuration removed",
        11: "superseded by another VPN", 12: "user logout", 13: "user switch", 14: "connection failed", 15: "sleep",
        16: "app update", 17: "internal error",
    ]

    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
        Task { @MainActor in
            guard let msg = try? JSONDecoder().decode(TunnelMessage.self, from: messageData) else { completionHandler?(nil); return }
            let reply = await controller.handle(msg)
            completionHandler?(try? JSONEncoder().encode(reply))
        }
    }

    override func wake() {
        Task { @MainActor in controller.wake() }
    }
}
