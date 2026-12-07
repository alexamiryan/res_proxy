import ResProxyCore
import SwiftUI
import UIKit

/// Settings → Tailnet, arranged like android/.../ui/TailnetSection.kt: until this iPhone has joined, a guided setup
/// (auth key first, or browser sign-in); after, its state, devices, Advanced and removal. The node runs in the tunnel
/// while ResProxy is on and the active chain has the tailnet on (the switch here sets it for that chain).
struct TailnetView: View {
    @EnvironmentObject var model: AppModel

    var body: some View {
        Form {
            if model.tailnetJoined == nil && !model.settings.tailnet.enabled {
                TailnetSetup()
            } else {
                TailnetJoined()
            }
        }
        .navigationTitle("Tailnet")
        .onAppear { model.startPolling() }
    }
}

/// One line for the state: Settings hub subtitle and Home card.
@MainActor
func tailnetSummary(_ model: AppModel) -> String {
    let t = model.tailnet
    if model.tailnetJoined == nil && !model.settings.tailnet.enabled { return "Not set up" }
    if !model.tailnetOn { return "Off in this chain" }
    if !model.isActive { return "Starts with ResProxy" }
    if t.error != nil { return "Couldn't start" }
    guard let st = t.status else { return "Starting…" }
    if st.running { return [st.shortName, st.ipv4 ?? ""].filter { !$0.isEmpty }.joined(separator: " · ") }
    if st.needsLogin { return "Waiting for sign-in" }
    return "Connecting…"
}

// MARK: setup

private struct TailnetSetup: View {
    @EnvironmentObject var model: AppModel
    enum Method { case key, browser }
    @State private var method = Method.key
    @State private var key = ""
    @State private var busy = false

    private var trimmed: String { key.trimmingCharacters(in: .whitespacesAndNewlines) }
    private var keyOk: Bool { Tailnet.validAuthKey(trimmed) }

    var body: some View {
        Section {
            Text("Add this iPhone to your Tailscale network. Apps on it then reach your other devices by name while ResProxy is on, in the chains you turn the tailnet on for. The Tailscale app isn't needed.")
                .font(.footnote).foregroundStyle(.secondary)
        }
        Section("How to add this iPhone") {
            choice(.key, "With an auth key", "Recommended. Nothing to sign in to on this iPhone.")
            if method == .key {
                TextField("tskey-auth-…", text: $key)
                    .textInputAutocapitalization(.never).autocorrectionDisabled().font(.callout.monospaced())
                if !trimmed.isEmpty && !keyOk {
                    Text("An auth key starts with tskey-").font(.footnote).foregroundStyle(Brand.down)
                }
                Text("Make one on a computer: Tailscale admin console → Settings → Keys → Generate auth key. Leave “Ephemeral” off; turn “Pre-approved” on if your tailnet asks to approve new devices. The key stays on this iPhone only.")
                    .font(.footnote).foregroundStyle(.secondary)
            }
            choice(.browser, "Sign in with a browser", "Opens Tailscale's sign-in page (Google, Microsoft, GitHub, …) to approve this iPhone.")
        }
        Section {
            Button {
                busy = true
                Task {
                    // Signing in with a browser drops any saved key.
                    await model.joinTailnet(authKey: method == .key ? trimmed : "")
                    busy = false
                }
            } label: {
                HStack { Spacer(); if busy { ProgressView() } else { Text("Add this iPhone").bold() }; Spacer() }
            }
            .disabled(busy || (method == .key && !keyOk))
        } footer: {
            Text("Adding it turns ResProxy on with the current chain. iOS runs one VPN at a time: if the Tailscale app's VPN is on, turn it off.")
        }
        TailnetAdvanced(joined: false)
    }

    private func choice(_ m: Method, _ title: String, _ sub: String) -> some View {
        Button { method = m } label: {
            HStack(alignment: .top, spacing: 12) {
                Image(systemName: method == m ? "largecircle.fill.circle" : "circle")
                    .foregroundStyle(method == m ? Brand.green : .secondary).font(.title3)
                VStack(alignment: .leading, spacing: 2) {
                    Text(title).foregroundStyle(.primary)
                    Text(sub).font(.footnote).foregroundStyle(.secondary)
                }
            }
        }
        .buttonStyle(.plain)
    }
}

// MARK: joined

private struct TailnetJoined: View {
    @EnvironmentObject var model: AppModel
    @Environment(\.openURL) private var openURL
    @State private var showOffline = false
    @State private var confirmRemove = false
    @State private var removeError: String?
    @State private var busy = false

    var body: some View {
        let t = model.tailnet
        let st = t.status
        Section {
            Toggle(isOn: Binding(get: { model.tailnetOn }, set: { v in Task { await model.setTailnetEnabled(v) } })) {
                VStack(alignment: .leading, spacing: 2) {
                    Text(stateTitle)
                    if let sub = stateSubtitle { Text(sub).font(.footnote).foregroundStyle(.secondary) }
                }
            }
            .tint(Brand.green)
            if let st, st.needsLogin, !st.authUrl.isEmpty, let url = URL(string: st.authUrl) {
                Button("Finish signing in") { openURL(url) }
            }
            if !model.isActive, let e = model.error {
                // ResProxy couldn't start (e.g. the chain's proxy has no account yet): the node can't run without it.
                Text(e).font(.footnote).foregroundStyle(Brand.down)
            }
            if model.settings.tailnet.enabled, let st, st.needsLogin, model.tailnetJoined == nil {
                Button("Cancel", role: .destructive) { Task { await model.setTailnetEnabled(false) } }
            }
        } footer: {
            Text("On or off per chain: this switch sets it for “\(model.settings.chain.name)”. The tailnet runs only while ResProxy is on. Your devices are reached directly, everything else goes through the chain.")
        }
        if let st, st.running {
            if let days = Tailnet.expiryDays(st) {
                Section {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(days < 0 ? "Sign-in expired" : "Sign-in expires \(Date(timeIntervalSince1970: Double(st.keyExpiry) / 1000).formatted(date: .abbreviated, time: .omitted))")
                        Text("Then add the iPhone again, or turn off key expiry for it in the Tailscale admin console.")
                            .font(.footnote).foregroundStyle(.secondary)
                    }
                }
            }
        }
        routesSection
        TailnetAdvanced(joined: true)
        Section {
            Button("Remove this iPhone from the tailnet", role: .destructive) { confirmRemove = true }.disabled(busy)
        } footer: {
            if let e = removeError {
                Text("Removed here, but Tailscale didn't confirm (\(e)). Delete the device in the admin console if it's still listed.")
            } else {
                Text("Logs out and forgets its key. Adding it again makes a new device.")
            }
        }
        .alert("Remove this iPhone from the tailnet?", isPresented: $confirmRemove) {
            Button("Remove", role: .destructive) {
                busy = true
                Task { removeError = await model.leaveTailnet(); busy = false }
            }
            Button("Cancel", role: .cancel) {}
        } message: { Text("It logs out and forgets its key. To use the tailnet again, add it again (auth key or sign-in).") }
        // Last: with the Mullvad add-on the tailnet lists hundreds of nodes.
        if let st, st.running { devices(st) }
    }

    private var stateTitle: String {
        let t = model.tailnet
        if !model.tailnetOn { return "Off in this chain" }
        if !model.isActive { return "On in this chain" }
        if t.error != nil { return "Couldn't start" }
        guard let st = t.status else { return "Starting…" }
        if st.running { return "Connected" }
        if st.needsLogin { return st.authUrl.isEmpty ? "Waiting for Tailscale" : "Waiting for sign-in" }
        return "Connecting…"
    }

    private var stateSubtitle: String? {
        let t = model.tailnet
        if !model.tailnetOn { return model.tailnetJoined.map { "In your tailnet as \($0). Turn on to reach your devices." } }
        if !model.isActive { return "It starts when ResProxy is on." }
        if let e = t.error { return e }
        guard let st = t.status else { return nil }
        if st.running { return [st.shortName, st.ipv4 ?? ""].filter { !$0.isEmpty }.joined(separator: " · ") }
        if st.needsLogin { return st.authUrl.isEmpty ? (st.error.isEmpty ? "Checking the auth key…" : st.error) : "Finish signing in to Tailscale to add this iPhone." }
        return st.error.isEmpty ? nil : st.error
    }

    /// Subnet routes other devices advertise (e.g. a home network behind a subnet router).
    @ViewBuilder private var routesSection: some View {
        let routes = model.tailnet.status?.routes ?? []
        Section {
            Toggle("Use subnet routes", isOn: Binding(get: { model.settings.tailnet.acceptRoutes },
                                                       set: { v in model.updateSettings { $0.tailnet.acceptRoutes = v } }))
                .tint(Brand.green)
        } footer: {
            if !model.settings.tailnet.acceptRoutes {
                Text("Networks other devices share (like your home network behind a subnet router) aren't used.")
            } else if routes.isEmpty {
                Text("Reach networks other devices share, like your home network behind a subnet router. None are shared right now (approve them in the Tailscale admin console).")
            } else {
                Text("Reached through the tailnet, with the proxy on or off: \(routes.joined(separator: ", ")). While this iPhone is on one of these networks itself (at home), it reaches them directly over Wi-Fi.")
            }
        }
    }

    @ViewBuilder private func devices(_ st: TailnetStatus) -> some View {
        let own = st.peers.filter { !$0.mullvad }
        let mullvad = st.peers.filter(\.mullvad)
        let online = own.filter(\.online)
        let offline = own.filter { !$0.online }
        Section {
            if own.isEmpty { Text("No other devices in this tailnet yet.").foregroundStyle(.secondary) }
            ForEach(online) { peerRow($0) }
            if !offline.isEmpty {
                DisclosureGroup(isExpanded: $showOffline) {
                    ForEach(offline) { peerRow($0) }
                } label: {
                    Text("\(offline.count) offline device\(offline.count == 1 ? "" : "s")").foregroundStyle(.secondary)
                }
            }
            if !mullvad.isEmpty {
                NavigationLink { MullvadPeersView(peers: mullvad) } label: {
                    HStack {
                        Text("Mullvad exit nodes")
                        Spacer()
                        Text(verbatim: "\(mullvad.count)").foregroundStyle(.secondary)
                    }
                }
            }
        } header: {
            Text("Your devices")
        } footer: {
            Text("Apps reach them by name (\(online.first?.shortName ?? own.first?.shortName ?? "laptop"), or the full name) or by their 100.x address. Other devices can't open connections to this iPhone.")
        }
    }

    private func peerRow(_ p: TailnetPeer) -> some View {
        HStack {
            Circle().fill(p.online ? Brand.connected : Brand.idle).frame(width: 8, height: 8)
            VStack(alignment: .leading, spacing: 2) {
                Text(verbatim: p.shortName)
                Text(verbatim: [p.ipv4 ?? "", p.os].filter { !$0.isEmpty }.joined(separator: " · "))
                    .font(.footnote).foregroundStyle(.secondary)
                if !p.routes.isEmpty {
                    Text(verbatim: "Routes " + p.routes.joined(separator: ", ")).font(.footnote).foregroundStyle(.secondary)
                }
            }
        }
        .contextMenu {
            Button("Copy name") { UIPasteboard.general.string = p.shortName }
            if let ip = p.ipv4 { Button("Copy \(ip)") { UIPasteboard.general.string = ip } }
        }
    }
}

/// The tailnet's Mullvad exit nodes (its Mullvad add-on), apart from own devices: a searchable list by name.
private struct MullvadPeersView: View {
    let peers: [TailnetPeer]
    @State private var query = ""

    var body: some View {
        let q = query.trimmingCharacters(in: .whitespaces).lowercased()
        let shown = peers.filter { q.isEmpty || $0.shortName.lowercased().contains(q) || $0.dnsName.lowercased().contains(q) }
            .sorted { $0.shortName < $1.shortName }
        List {
            Section {
                ForEach(shown) { p in
                    HStack {
                        Circle().fill(p.online ? Brand.connected : Brand.idle).frame(width: 8, height: 8)
                        VStack(alignment: .leading, spacing: 2) {
                            Text(verbatim: p.shortName)
                            if let ip = p.ipv4 { Text(verbatim: ip).font(.footnote).foregroundStyle(.secondary) }
                        }
                    }
                }
            } footer: {
                Text("Exit nodes from your tailnet's Mullvad add-on. Use one in a chain: Home → Add a hop → Tailnet exit node.")
            }
        }
        .searchable(text: $query, prompt: "Country or city code, e.g. se-sto")
        .navigationTitle("Mullvad exit nodes")
    }
}

// MARK: advanced

private struct TailnetAdvanced: View {
    @EnvironmentObject var model: AppModel
    let joined: Bool
    @State private var open = false
    @State private var hostname = ""
    @State private var server = ""

    private var defaultName: String { Tailnet.defaultHostname(model: UIDevice.current.model) }

    var body: some View {
        Section {
            DisclosureGroup(isExpanded: $open) {
                VStack(alignment: .leading, spacing: 4) {
                    Text("Device name").font(.footnote).foregroundStyle(.secondary)
                    TextField(defaultName, text: $hostname)
                        .textInputAutocapitalization(.never).autocorrectionDisabled()
                        .onSubmit { save() }
                    Text("How this iPhone is listed in your tailnet and the name other devices use for it. Empty: \(defaultName).")
                        .font(.footnote).foregroundStyle(.secondary)
                }
                VStack(alignment: .leading, spacing: 4) {
                    Text("Coordination server").font(.footnote).foregroundStyle(.secondary)
                    TextField("Tailscale", text: $server)
                        .textInputAutocapitalization(.never).autocorrectionDisabled().keyboardType(.URL)
                        .onSubmit { save() }
                    Text("Leave empty for Tailscale. Only for a self-hosted Headscale server (https://…)." + (joined ? " Changing it moves this iPhone to a different tailnet." : ""))
                        .font(.footnote).foregroundStyle(.secondary)
                }
            } label: {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Advanced")
                    if !open { Text("Device name, server. The defaults are fine for most people.").font(.footnote).foregroundStyle(.secondary) }
                }
            }
        }
        .onAppear {
            hostname = model.settings.tailnet.hostname
            server = model.settings.tailnet.controlUrl
        }
        .onDisappear { save() }
        .onChange(of: open) { if !$0 { save() } }
    }

    private func save() {
        let h = hostname.trimmingCharacters(in: .whitespaces), c = server.trimmingCharacters(in: .whitespaces)
        guard h != model.settings.tailnet.hostname || c != model.settings.tailnet.controlUrl else { return }
        model.updateSettings { $0.tailnet.hostname = h; $0.tailnet.controlUrl = c }
    }
}

// MARK: home card

/// Home: the tailnet's state with an on/off switch; "Not set up" opens the setup. "Finish signing in" when needed.
struct TailnetHomeCard: View {
    @EnvironmentObject var model: AppModel
    @Environment(\.openURL) private var openURL

    var body: some View {
        let setUp = model.tailnetJoined != nil || model.settings.tailnet.enabled
        Card {
            NavigationLink { TailnetView() } label: {
                HStack(spacing: 12) {
                    Image(systemName: "point.3.connected.trianglepath.dotted")
                        .font(.title3).foregroundStyle(model.tailnet.status?.running == true ? Brand.green : .secondary)
                        .frame(width: 28)
                    VStack(alignment: .leading, spacing: 2) {
                        CardLabel("Tailnet")
                        Text(verbatim: tailnetSummary(model)).foregroundStyle(.primary)
                        if !setUp {
                            Text("Tap to add this iPhone to your Tailscale network").font(.footnote).foregroundStyle(.secondary)
                        }
                    }
                    Spacer()
                    if setUp {
                        Toggle("", isOn: Binding(get: { model.tailnetOn }, set: { v in Task { await model.setTailnetEnabled(v) } }))
                            .labelsHidden().tint(Brand.green)
                    } else {
                        Image(systemName: "chevron.right").foregroundStyle(.tertiary)
                    }
                }
            }
            .buttonStyle(.plain)
            if let st = model.tailnet.status, st.needsLogin, !st.authUrl.isEmpty, let url = URL(string: st.authUrl) {
                Button("Finish signing in") { openURL(url) }.buttonStyle(.borderedProminent).tint(Brand.green)
            }
        }
    }
}
