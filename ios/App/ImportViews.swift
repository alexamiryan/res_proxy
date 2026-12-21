// Settings → Import: a QR code, pasted text, a file or a resproxy:// link (shared/FORMAT.md → Chain links). What it
// holds is recognised (`Importer.classify`) and shown before anything is saved: a WireGuard config becomes a VPN
// profile, proxy lines go to a provider's ISP / mobile list, a chain link adds the chain, a backup opens the backup
// import. Also the chain share sheet (link + QR code; the VPN profile's private key only when ticked).

import AVFoundation
import CoreImage.CIFilterBuiltins
import ResProxyCore
import SwiftUI
import UniformTypeIdentifiers

/// Something to import that came from outside the Import page (a link or a file opened with the app).
struct IncomingImport: Identifiable, Equatable {
    let id = UUID()
    var text: String
    var name = ""
}

extension AppModel {
    /// Text of a resproxy:// link or a file iOS handed to the app; nil if it can't be read.
    static func importText(_ url: URL) -> IncomingImport? {
        if url.scheme?.lowercased() == "resproxy" { return IncomingImport(text: url.absoluteString) }
        guard url.isFileURL else { return nil }
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
        let data = try? Data(contentsOf: url)
        // Files opened from other apps are copied into the app's container (Documents/Inbox or tmp/…-Inbox): don't keep a
        // plaintext private key there. Files picked in place elsewhere stay.
        let home = URL(fileURLWithPath: NSHomeDirectory()).resolvingSymlinksInPath().path
        if url.resolvingSymlinksInPath().path.hasPrefix(home + "/") {
            try? FileManager.default.removeItem(at: url)
        }
        guard let data, data.count < 1 << 20, let text = String(data: data, encoding: .utf8) else { return nil }
        return IncomingImport(text: text, name: url.deletingPathExtension().lastPathComponent)
    }

    /// Adds a shared chain (and its VPN profile if it came along). Returns the chain's id.
    @discardableResult
    func importChain(_ share: ChainShare, use: Bool) -> String {
        // The VPN profile is saved before the settings: the tunnel rebuilds on the settings change and needs it.
        var tmp = settings
        let r = tmp.importChain(share, profiles: vpnProfiles)
        guard let c = tmp.chains.first(where: { $0.id == r.id }) else { return "" }
        if r.profiles != vpnProfiles { saveVpnProfiles(r.profiles) }
        updateSettings { s in
            s.chains.append(c)
            if use { s.activeChain = c.id }
        }
        return c.id
    }
}

struct ImportView: View {
    @EnvironmentObject var model: AppModel
    @Environment(\.dismiss) private var dismiss
    var initial: IncomingImport?
    @State private var text = ""
    @State private var name = ""
    @State private var scanning = false
    @State private var picking = false
    @State private var note: String?
    @State private var done: String?
    @State private var backup: String?

    private var content: ImportContent { Importer.classify(text, name: name) }

    var body: some View {
        Form {
            Section {
                Button { scanning = true } label: { Label("Scan QR code", systemImage: "qrcode.viewfinder") }
                Button {
                    text = UIPasteboard.general.string ?? ""; name = ""; done = nil
                    note = text.isEmpty ? "The clipboard is empty" : nil
                } label: { Label("Paste", systemImage: "doc.on.clipboard") }
                Button { picking = true } label: { Label("Choose file", systemImage: "folder") }
            } footer: {
                Text("A WireGuard config (.conf or its QR code), proxy lines (host:port:user:pass), a chain someone shared, or a ResProxy backup.")
            }
            if let n = note { Section { Text(n).foregroundStyle(Brand.down) } }
            if let d = done {
                Section { Label(d, systemImage: "checkmark.circle.fill").foregroundStyle(Brand.connected) }
            } else if !text.isEmpty {
                preview
            }
        }
        .navigationTitle("Import")
        .navigationBarTitleDisplayMode(.inline)
        .onAppear {
            if let i = initial, text.isEmpty { text = i.text; name = i.name }
        }
        .sheet(isPresented: $scanning) {
            QRScanSheet { code in
                scanning = false
                // A pairing QR code (Accept configs → Show QR code): the Push page sends to it.
                if let q = PushQrLink(link: code) { model.pushLink = q; model.pushLinkExternal = false; model.showPushPage = true; return }
                text = code; name = ""; done = nil; note = nil
            }
        }
        .sheet(item: Binding(get: { backup.map { IncomingImport(text: $0) } }, set: { if $0 == nil { backup = nil } })) { b in
            ImportSheet(initial: b.text) { msg in done = msg }
        }
        .fileImporter(isPresented: $picking, allowedContentTypes: [.plainText, .text, .data, .commaSeparatedText]) { r in
            guard case .success(let url) = r, let i = AppModel.importText(url) else { note = "Couldn't read that file"; return }
            text = i.text; name = i.name; done = nil; note = nil
        }
    }

    @ViewBuilder private var preview: some View {
        switch content {
        case .wireguard(let config, let n):
            WireGuardImport(config: config, name: n) { done = $0 }
        case .proxies(let t, _):
            ProxiesImport(text: t) { done = $0 }
        case .chain(let share):
            ChainImport(share: share) { done = $0 }
        case .backup(let t):
            Section {
                Text("This is a ResProxy backup. Importing it replaces this iPhone's setup.")
                Button("Import backup…") { backup = t }
            }
        case .unknown:
            Section {
                Text("Not something ResProxy can import.").foregroundStyle(Brand.down)
                Text(verbatim: String(text.prefix(300))).font(.caption.monospaced()).foregroundStyle(.secondary)
            }
        }
    }
}

private struct WireGuardImport: View {
    @EnvironmentObject var model: AppModel
    let config: String
    @State var name: String
    let done: (String) -> Void

    init(config: String, name: String, done: @escaping (String) -> Void) {
        self.config = config; _name = State(initialValue: name); self.done = done
    }

    var body: some View {
        let parsed = try? WireGuardConfig.parse(config)
        let exists = model.vpnProfiles.contains { $0.config.trimmingCharacters(in: .whitespacesAndNewlines) == config.trimmingCharacters(in: .whitespacesAndNewlines) }
        Section {
            TextField("Name", text: $name)
            if let p = parsed { LabeledContent("Server") { Text(verbatim: p.endpoint).foregroundStyle(.secondary) } }
            if exists { Text("You already have this VPN profile.").font(.footnote).foregroundStyle(.secondary) }
            Button("Save VPN profile") {
                var list = model.vpnProfiles
                let n = name.trimmingCharacters(in: .whitespaces)
                list.append(VpnProfile(name: n.isEmpty ? "VPN \(list.count + 1)" : n, config: config))
                model.saveVpnProfiles(list)
                done("Saved VPN profile “\(n.isEmpty ? "VPN \(list.count)" : n)”. Use it in a chain's VPN hop.")
            }
            .disabled(exists)
        } header: { Text("WireGuard config") }
    }
}

private struct ProxiesImport: View {
    @EnvironmentObject var model: AppModel
    let text: String
    let done: (String) -> Void
    @State private var target = ProxyTarget(provider: .IPROYAL, type: .ISP)

    struct ProxyTarget: Hashable { var provider: Provider; var type: ProxyType }

    private var targets: [ProxyTarget] {
        Provider.shown.flatMap { p in p.types.filter { $0 != .RESIDENTIAL }.map { ProxyTarget(provider: p, type: $0) } }
    }

    var body: some View {
        let parsed = Providers.parseProxyList(text, provider: target.provider, type: target.type)
        Section {
            Picker("Add to", selection: $target) {
                ForEach(targets, id: \.self) { t in Text(verbatim: "\(t.provider.label) · \(t.type.shortLabel)").tag(t) }
            }
            ForEach(Array(parsed.prefix(20).enumerated()), id: \.offset) { _, p in
                Text(verbatim: p.address).font(.callout.monospaced())
            }
            if parsed.count > 20 { Text(verbatim: "… and \(parsed.count - 20) more").foregroundStyle(.secondary) }
            Button("Add \(parsed.count) prox\(parsed.count == 1 ? "y" : "ies")") {
                let t = target
                model.updateAccount(t.provider) { $0.proxies = Providers.addProxies($0.proxies, parsed) }
                done("Added \(parsed.count) to \(t.provider.label) \(t.type.shortLabel). Pick one on Home → Proxy.")
            }
            .disabled(parsed.isEmpty)
        } header: { Text(verbatim: "Proxies: \(parsed.count)") }
    }
}

private struct ChainImport: View {
    @EnvironmentObject var model: AppModel
    let share: ChainShare
    let done: (String) -> Void

    var body: some View {
        Section {
            LabeledContent("Name") { Text(verbatim: share.chain.name.isEmpty ? "Shared chain" : share.chain.name) }
            ForEach(Array(share.chain.hops.enumerated()), id: \.offset) { _, h in
                LabeledContent(hopKind(h.kind)) { Text(verbatim: hopText(h)).foregroundStyle(hopMissing(h) ? Brand.down : .secondary) }
            }
            if share.chain.hops.isEmpty { Text("Direct (no hops)").foregroundStyle(.secondary) }
            // A link can come from anywhere: show everything it sets.
            LabeledContent("DNS") { Text(verbatim: dnsText).foregroundStyle(.secondary).lineLimit(3) }
            LabeledContent("If the IP fails") { Text(share.chain.warnOnly ? "Warn only" : "Block").foregroundStyle(.secondary) }
            LabeledContent("Tailnet") {
                Text(share.chain.usesTailnet ? "On" : share.chain.tailnet == nil ? "As now" : "Off").foregroundStyle(.secondary)
            }
            if let p = share.usedProfile {
                // Where the link's own WireGuard profile sends this iPhone's traffic.
                LabeledContent("VPN server") {
                    Text(verbatim: (try? WireGuardConfig.parse(p.config).endpoint).flatMap { $0.isEmpty ? nil : $0 } ?? "Not readable")
                        .foregroundStyle(.secondary)
                }
            }
            if share.chain.hops.contains(where: hopMissing) {
                Text("Hops in red aren't set up on this iPhone yet: tap them on Home after adding the chain.")
                    .font(.footnote).foregroundStyle(.secondary)
            }
            Button("Add and use") { model.importChain(share, use: true); done("Added the chain and made it the active one.") }
            Button("Add") { model.importChain(share, use: false); done("Added the chain. Switch to it on Home.") }
        } header: { Text("Chain") } footer: {
            if share.usedProfile != nil { Text("Includes its VPN profile (with the private key); it is added to your VPN profiles.") }
        }
    }

    private var dnsText: String {
        let d = share.chain.dns
        switch d.mode {
        case .DEFAULT: return "This iPhone's default"
        case .AUTO: return "Automatic"
        case .TAILNET: return "Tailnet DNS"
        case .CUSTOM: return d.servers.isEmpty ? "Automatic" : d.servers.joined(separator: "\n")
        }
    }

    private func hopKind(_ k: HopKind) -> String {
        switch k { case .EXIT: return "Exit node"; case .VPN: return "VPN"; case .PROXY: return "Proxy" }
    }

    private func hopText(_ h: Hop) -> String {
        switch h.kind {
        case .EXIT: return h.exitNodeName.isEmpty ? "Exit node" : h.exitNodeName
        case .VPN:
            if let p = share.usedProfile { return p.name + " (from the link)" }
            switch VpnExit.parse(h.vpn) {
            case .mullvad(let code): return "Mullvad " + code
            case .imported(let id): return model.vpnProfiles.first { $0.id == id }?.name ?? "A VPN profile you don't have"
            case nil: return "?"
            }
        case .PROXY:
            let place = h.location.label
            return "\(h.provider.label) \(h.proxyType.shortLabel)" + (h.proxyType == .RESIDENTIAL && !place.isEmpty ? " · \(place)" : "")
        }
    }

    private func hopMissing(_ h: Hop) -> Bool {
        switch h.kind {
        case .EXIT: return model.tailnetJoined == nil || !model.exitNodes.contains { $0.id == h.exitNode }
        case .VPN:
            if share.usedProfile != nil { return false }
            switch VpnExit.parse(h.vpn) {
            case .mullvad: return model.mullvad == nil
            case .imported(let id): return !model.vpnProfiles.contains { $0.id == id }
            case nil: return true
            }
        case .PROXY: return !(model.accounts.first { $0.provider == h.provider }?.ready(h.proxyType) ?? false)
        }
    }
}

// MARK: - share a chain

struct ShareChainView: View {
    @EnvironmentObject var model: AppModel
    @Environment(\.dismiss) private var dismiss
    let chain: Chain
    @State private var includeKey = false
    @State private var copied = false
    @State private var sending: String?
    @State private var sendResult: String?

    /// The user's other devices that may run ResProxy for Android (iPhones can't receive: no inbound on iOS).
    private var peers: [TailnetPeer] {
        guard let st = model.tailnet.status, model.tailnet.running else { return [] }
        return st.peers.sorted { ($0.online ? 0 : 1, $0.shortName) < ($1.online ? 0 : 1, $1.shortName) }
    }

    private var profile: VpnProfile? {
        guard case .imported(let id)? = chain.hop(.VPN).flatMap({ VpnExit.parse($0.vpn) }) else { return nil }
        return model.vpnProfiles.first { $0.id == id }
    }

    private var link: String { model.settings.shareChain(chain, profile: includeKey ? profile : nil).link }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    if let img = qrImage(link) {
                        Image(uiImage: img).interpolation(.none).resizable().scaledToFit()
                            .frame(maxWidth: 280).frame(maxWidth: .infinity).padding(.vertical, 8)
                    } else {
                        Text("Too long for a QR code: share the link instead.").foregroundStyle(.secondary)
                    }
                } footer: {
                    Text("Scan it in ResProxy on the other device (Settings → Import), or send the link. Accounts and passwords never travel; each device uses its own.")
                }
                if profile != nil {
                    Section {
                        Toggle("Include the VPN profile", isOn: $includeKey)
                    } footer: {
                        Text(includeKey ? "The link contains the profile's private key: anyone who has it can use that VPN. Send it only to your own devices."
                             : "Without it, the other device needs the same VPN profile and picks it for the VPN hop.")
                    }
                }
                if !peers.isEmpty {
                    Section {
                        ForEach(peers) { p in
                            // Only ResProxy for Android listens for chains (iOS can't, computers have only the extension).
                            let cantReceive = p.os.lowercased() != "android"
                            Button {
                                send(to: p)
                            } label: {
                                HStack {
                                    VStack(alignment: .leading) {
                                        Text(p.shortName)
                                        Text(cantReceive ? "\(p.os.isEmpty ? "This device" : p.os): can't receive" : p.online ? p.os : "Offline: may not answer")
                                            .font(.caption).foregroundStyle(.secondary)
                                    }
                                    Spacer()
                                    if sending == p.id { ProgressView() }
                                }
                            }
                            .disabled(cantReceive || sending != nil)
                        }
                    } header: {
                        Text("Send to your device")
                    } footer: {
                        Text(sendResult ?? "Over the tailnet, to ResProxy on an Android device of yours; it opens there for a look before saving.")
                    }
                }
                Section {
                    ShareLink(item: link) { Label("Share link", systemImage: "square.and.arrow.up") }
                    Button {
                        UIPasteboard.general.string = link
                        copied = true
                    } label: { Label(copied ? "Copied" : "Copy link", systemImage: copied ? "checkmark" : "doc.on.doc") }
                }
            }
            .navigationTitle("Share “\(chain.name)”")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { ToolbarItem(placement: .confirmationAction) { Button("Done") { dismiss() } } }
            .onChange(of: includeKey) { _ in copied = false }
        }
    }

    private func send(to p: TailnetPeer) {
        sending = p.id
        let target = p.ips.first ?? p.shortName
        let l = link
        Task {
            let why = await model.sendChain(to: target, link: l)
            sendResult = why.map { "Not sent to \(p.shortName): \($0)" } ?? "Sent to \(p.shortName). Open the notification there to save it."
            sending = nil
        }
    }

    private func qrImage(_ s: String) -> UIImage? {
        let f = CIFilter.qrCodeGenerator()
        f.message = Data(s.utf8)
        f.correctionLevel = "L"
        guard let out = f.outputImage else { return nil }
        let scaled = out.transformed(by: CGAffineTransform(scaleX: 8, y: 8))
        guard let cg = CIContext().createCGImage(scaled, from: scaled.extent) else { return nil }
        return UIImage(cgImage: cg)
    }
}

// MARK: - QR scanner

struct QRScanSheet: View {
    @Environment(\.dismiss) private var dismiss
    let found: (String) -> Void
    @State private var denied = AVCaptureDevice.authorizationStatus(for: .video) == .denied

    var body: some View {
        NavigationStack {
            Group {
                if denied {
                    VStack(spacing: 12) {
                        Text("ResProxy can't use the camera.").font(.headline)
                        Text("Allow it in Settings → ResProxy → Camera, or paste the text instead.").foregroundStyle(.secondary)
                        Button("Open Settings") { if let u = URL(string: UIApplication.openSettingsURLString) { UIApplication.shared.open(u) } }
                    }
                    .multilineTextAlignment(.center).padding()
                } else {
                    QRScanner(found: found, denied: { denied = true }).ignoresSafeArea(edges: .bottom)
                }
            }
            .navigationTitle("Scan QR code")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } } }
        }
    }
}

private struct QRScanner: UIViewControllerRepresentable {
    let found: (String) -> Void
    let denied: () -> Void

    func makeUIViewController(context: Context) -> ScannerController {
        let c = ScannerController()
        c.found = found
        c.denied = denied
        return c
    }

    func updateUIViewController(_ c: ScannerController, context: Context) {}

    final class ScannerController: UIViewController, AVCaptureMetadataOutputObjectsDelegate {
        var found: ((String) -> Void)?
        var denied: (() -> Void)?
        private let session = AVCaptureSession()
        private var preview: AVCaptureVideoPreviewLayer?
        private var done = false

        override func viewDidLoad() {
            super.viewDidLoad()
            view.backgroundColor = .black
            AVCaptureDevice.requestAccess(for: .video) { ok in
                DispatchQueue.main.async { ok ? self.setUp() : self.denied?() }
            }
        }

        private func setUp() {
            guard let dev = AVCaptureDevice.default(for: .video), let input = try? AVCaptureDeviceInput(device: dev),
                  session.canAddInput(input) else { return }
            session.addInput(input)
            let out = AVCaptureMetadataOutput()
            guard session.canAddOutput(out) else { return }
            session.addOutput(out)
            out.setMetadataObjectsDelegate(self, queue: .main)
            out.metadataObjectTypes = [.qr]
            let p = AVCaptureVideoPreviewLayer(session: session)
            p.videoGravity = .resizeAspectFill
            p.frame = view.layer.bounds
            view.layer.addSublayer(p)
            preview = p
            DispatchQueue.global(qos: .userInitiated).async { self.session.startRunning() }
        }

        override func viewDidLayoutSubviews() {
            super.viewDidLayoutSubviews()
            preview?.frame = view.layer.bounds
        }

        override func viewWillDisappear(_ animated: Bool) {
            super.viewWillDisappear(animated)
            let s = session
            DispatchQueue.global(qos: .userInitiated).async { s.stopRunning() }
        }

        func metadataOutput(_ output: AVCaptureMetadataOutput, didOutput objects: [AVMetadataObject], from connection: AVCaptureConnection) {
            guard !done, let code = (objects.first as? AVMetadataMachineReadableCodeObject)?.stringValue else { return }
            done = true
            UINotificationFeedbackGenerator().notificationOccurred(.success)
            found?(code)
        }
    }
}
