// Chains on the home screen (shared/FORMAT.md → Chains): saved chains as pills (tap to switch, hold for rename /
// duplicate / delete) and the active chain's route, Phone → hops → Internet, with each hop editable and removable.
// The proxy and VPN pickers still edit the legacy fields; saving pushes those into the active chain.

import ResProxyCore
import SwiftUI

struct ChainStrip: View {
    @EnvironmentObject var model: AppModel
    @State private var renaming: Chain?
    @State private var newName = ""
    @State private var deleting: Chain?

    var body: some View {
        let s = model.settings
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 8) {
                ForEach(s.chains) { c in
                    let on = c.id == s.activeChain
                    Button {
                        UISelectionFeedbackGenerator().selectionChanged()
                        model.selectChain(c.id)
                    } label: {
                        Text(c.name.isEmpty ? "Unnamed" : c.name)
                            .font(.subheadline.weight(on ? .semibold : .regular))
                            .padding(.horizontal, 14).padding(.vertical, 8)
                            .foregroundStyle(on ? Color.white : Color.primary)
                            .background(on ? Brand.green : Color(.secondarySystemGroupedBackground), in: Capsule())
                    }
                    .buttonStyle(.plain)
                    .contextMenu {
                        Button { newName = c.name; renaming = c } label: { Label("Rename", systemImage: "pencil") }
                        Button { model.addChain(copying: c.id) } label: { Label("Duplicate", systemImage: "plus.square.on.square") }
                        if s.chains.count > 1 {
                            Button(role: .destructive) { deleting = c } label: { Label("Delete", systemImage: "trash") }
                        }
                    }
                    .accessibilityAddTraits(on ? .isSelected : [])
                }
                Button { model.addChain() } label: {
                    Image(systemName: "plus").font(.subheadline.weight(.semibold))
                        .padding(.horizontal, 14).padding(.vertical, 8)
                        .background(Color(.secondarySystemGroupedBackground), in: Capsule())
                }
                .buttonStyle(.plain)
                .accessibilityLabel("New chain")
            }
            .padding(.horizontal, 16)
        }
        .padding(.horizontal, -16)
        .alert("Rename chain", isPresented: Binding(get: { renaming != nil }, set: { if !$0 { renaming = nil } })) {
            TextField("Name", text: $newName)
            Button("Save") { if let c = renaming { model.renameChain(c.id, newName) } }
            Button("Cancel", role: .cancel) {}
        }
        .confirmationDialog("Delete “\(deleting?.name ?? "")”?", isPresented: Binding(get: { deleting != nil }, set: { if !$0 { deleting = nil } }),
                            titleVisibility: .visible) {
            Button("Delete", role: .destructive) { if let c = deleting { model.deleteChain(c.id) } }
        }
    }
}

/// The active chain's route. Tapping a hop opens its picker; × removes it.
struct RouteCard: View {
    @EnvironmentObject var model: AppModel
    let onVpn: () -> Void
    let onProxy: () -> Void
    @State private var showDns = false
    @State private var confirmDirect: HopKind?

    private var s: AppSettings { model.settings }
    private var chain: Chain { s.chain }

    var body: some View {
        Card(spacing: 0) {
            HStack {
                CardLabel("Route")
                Spacer()
                Text(exitNote).font(.caption).foregroundStyle(.secondary)
            }
            .padding(.bottom, 6)
            endpoint("iphone", "This iPhone")
            ForEach(Array(chain.hops.enumerated()), id: \.offset) { _, h in
                connector
                hopRow(h)
            }
            connector
            endpoint("globe", "Internet")
            // Exit nodes come with the tailnet exit-node support; a VPN always goes before the proxy.
            if chain.hop(.VPN) == nil || chain.hop(.PROXY) == nil {
                Divider().padding(.vertical, 8)
                Menu {
                    if chain.hop(.VPN) == nil {
                        Button { onVpn() } label: { Label("VPN", systemImage: "lock.shield") }
                    }
                    if chain.hop(.PROXY) == nil {
                        Button { addProxy() } label: { Label("Proxy", systemImage: "server.rack") }
                    }
                } label: {
                    Label("Add a hop", systemImage: "plus.circle").font(.subheadline.weight(.medium)).frame(maxWidth: .infinity, alignment: .leading)
                }
            }
            if chain.exit?.kind == .PROXY {
                Divider().padding(.vertical, 8)
                HStack {
                    Text("If the IP fails").font(.subheadline)
                    Spacer()
                    Picker("If the IP fails", selection: Binding(get: { chain.badIpAction ?? .BLOCK },
                                                                 set: { v in model.updateActiveChain { $0.badIpAction = v } })) {
                        Text("Block").tag(BadIpAction.BLOCK)
                        Text("Warn only").tag(BadIpAction.WARN)
                    }
                    .pickerStyle(.segmented).fixedSize()
                }
            }
            Divider().padding(.vertical, 8)
            Button { showDns = true } label: {
                HStack {
                    Text("DNS").font(.subheadline)
                    Spacer()
                    Text(dnsLabel).font(.subheadline).foregroundStyle(.secondary).lineLimit(1)
                    Image(systemName: "chevron.right").font(.caption.weight(.semibold)).foregroundStyle(.tertiary)
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
        }
        .sheet(isPresented: $showDns) { NavigationStack { DnsEditor() } }
        .confirmationDialog("Remove the last hop?", isPresented: Binding(get: { confirmDirect != nil }, set: { if !$0 { confirmDirect = nil } }),
                            titleVisibility: .visible) {
            Button("Remove", role: .destructive) { if let k = confirmDirect { remove(k, confirmed: true) } }
        } message: {
            Text("“\(chain.name)” will then connect directly: sites see your real IP.")
        }
    }

    private var exitNote: String {
        switch chain.exit?.kind {
        case .PROXY: return chain.warnOnly ? "Bad IPs only warn" : ""
        case .VPN: return "VPN exit · IP checks only warn"
        case .EXIT: return "Exit node · IP checks only warn"
        case nil: return "Direct"
        }
    }

    private var dnsLabel: String {
        chain.dns.mode == .CUSTOM && !chain.dns.servers.isEmpty ? chain.dns.servers.joined(separator: ", ") : "Automatic"
    }

    private var connector: some View {
        Rectangle().fill(Color.secondary.opacity(0.35)).frame(width: 2, height: 12).padding(.leading, 13)
    }

    private func endpoint(_ icon: String, _ text: String) -> some View {
        HStack(spacing: 10) {
            Image(systemName: icon).frame(width: 28).foregroundStyle(.secondary)
            Text(text).font(.subheadline).foregroundStyle(.secondary)
        }
    }

    @ViewBuilder private func hopRow(_ h: Hop) -> some View {
        HStack(spacing: 10) {
            Button { h.kind == .VPN ? onVpn() : onProxy() } label: {
                HStack(spacing: 10) {
                    Image(systemName: icon(h.kind)).frame(width: 28).foregroundStyle(Brand.green)
                    VStack(alignment: .leading, spacing: 1) {
                        Text(kindLabel(h.kind)).font(.caption).foregroundStyle(.secondary)
                        Text(value(h)).font(.headline).lineLimit(1).foregroundStyle(missing(h) ? Brand.down : Color.primary)
                        if h.kind == .PROXY, let line = model.balances[h.provider.rawValue]?.summary(), !line.isEmpty {
                            Text(line).font(.caption)
                                .foregroundStyle(model.balances[h.provider.rawValue]?.errors.isEmpty == false ? Brand.down : Color.secondary)
                        }
                    }
                    Spacer()
                    Image(systemName: "chevron.right").font(.caption.weight(.semibold)).foregroundStyle(.tertiary)
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            Button { remove(h.kind) } label: {
                Image(systemName: "xmark.circle.fill").font(.title3).foregroundStyle(.tertiary)
            }
            .buttonStyle(.plain)
            .accessibilityLabel("Remove \(kindLabel(h.kind))")
        }
        .padding(.vertical, 2)
    }

    /// A hop whose VPN is gone (removed elsewhere, e.g. by a backup import): the tunnel refuses it, tap to choose.
    private func missing(_ h: Hop) -> Bool {
        guard h.kind == .VPN else { return false }
        switch VpnExit.parse(h.vpn) {
        case .imported(let id): return !model.vpnProfiles.contains { $0.id == id }
        case .mullvad: return model.mullvad == nil
        case nil: return true
        }
    }

    private func icon(_ k: HopKind) -> String {
        switch k {
        case .EXIT: return "point.3.connected.trianglepath.dotted"
        case .VPN: return "lock.shield.fill"
        case .PROXY: return "server.rack"
        }
    }

    private func kindLabel(_ k: HopKind) -> String {
        switch k {
        case .EXIT: return "Tailnet exit node"
        case .VPN: return "VPN"
        case .PROXY: return "Proxy"
        }
    }

    private func value(_ h: Hop) -> String {
        switch h.kind {
        case .EXIT: return h.exitNodeName.isEmpty ? "Exit node" : h.exitNodeName
        case .VPN:
            switch VpnExit.parse(h.vpn) {
            case .imported(let id): return model.vpnProfiles.first { $0.id == id }?.name ?? "Removed — choose a VPN"
            case .mullvad(let code):
                return model.mullvad == nil ? "Mullvad account removed — choose a VPN" : "Mullvad · " + Mullvad.relayLabel(code, model.relays)
            case nil: return "Not chosen"
            }
        case .PROXY:
            // Residential: provider and place (the location card below has the details); ISP / mobile: the proxy.
            if h.proxyType == .RESIDENTIAL { return "\(h.provider.label) · \(h.location.label)" }
            let sel = s.selectedProxy(model.account(h.provider))
            return "\(h.provider.label) \(h.proxyType.shortLabel)" + (sel.map { " · \($0.label)" } ?? "")
        }
    }

    private func remove(_ k: HopKind, confirmed: Bool = false) {
        if !confirmed && chain.hops.count == 1 { confirmDirect = k; return }
        UIImpactFeedbackGenerator(style: .light).impactOccurred()
        model.updateActiveChain { $0.hops.removeAll { $0.kind == k } }
    }

    private func addProxy() {
        model.updateActiveChain { $0.hops.append(.proxy(s.provider, s.proxyType, proxyId: s.proxyId, location: s.location)) }
    }
}

/// The active chain's DNS: automatic (the exit resolves) or custom servers asked through the chain.
struct DnsEditor: View {
    @EnvironmentObject var model: AppModel
    @Environment(\.dismiss) private var dismiss
    @State private var custom = false
    @State private var text = ""
    @State private var loaded = false

    var body: some View {
        Form {
            Section {
                Picker("DNS", selection: $custom) {
                    Text("Automatic").tag(false)
                    Text("Custom").tag(true)
                }
                .pickerStyle(.segmented)
            } footer: {
                Text("Automatic: the proxy resolves names, a VPN uses its own DNS, an exit node 1.1.1.1 through it.")
            }
            if custom {
                Section {
                    TextField("1.1.1.1, 9.9.9.9 or https://…", text: $text, axis: .vertical)
                        .textInputAutocapitalization(.never).autocorrectionDisabled().keyboardType(.URL)
                } header: { Text("Servers") } footer: {
                    Text("IP addresses (asked over TCP) or https:// DoH URLs, one per line or separated by commas. Queries go through the whole chain.")
                }
                if let e = invalid { Section { Text(e).foregroundStyle(Brand.down).font(.footnote) } }
            }
        }
        .navigationTitle("DNS for “\(model.settings.chain.name)”")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
            ToolbarItem(placement: .confirmationAction) {
                Button("Save") { save(); dismiss() }.disabled(custom && (servers.isEmpty || invalid != nil))
            }
        }
        .onAppear {
            guard !loaded else { return }
            loaded = true
            let d = model.settings.chain.dns
            custom = d.mode == .CUSTOM
            text = d.servers.joined(separator: "\n")
        }
    }

    private var servers: [String] {
        text.split(whereSeparator: { $0 == "\n" || $0 == "," || $0 == " " }).map(String.init).filter { !$0.isEmpty }
    }

    /// Same rules as the engine: IPs (optionally with a port) or https:// URLs, never a hostname (it would need DNS).
    private var invalid: String? {
        for x in servers where !x.hasPrefix("https://") && !DnsEditor.isIpServer(x) {
            return "“\(x)” is neither an IP address nor an https:// URL"
        }
        return nil
    }

    static func isIpServer(_ s: String) -> Bool {
        var host = s
        if s.hasPrefix("["), let end = s.firstIndex(of: "]") {
            host = String(s[s.index(after: s.startIndex)..<end])
        } else if s.filter({ $0 == ":" }).count == 1, let c = s.firstIndex(of: ":") {
            host = String(s[..<c])
        }
        let v4 = host.split(separator: ".", omittingEmptySubsequences: false)
        if v4.count == 4, v4.allSatisfy({ UInt8($0) != nil }) { return true }
        return host.contains(":") && host.allSatisfy { $0.isHexDigit || $0 == ":" || $0 == "." }
    }

    private func save() {
        let list = servers
        model.updateActiveChain { $0.dns = custom && !list.isEmpty ? ChainDns(mode: .CUSTOM, servers: list) : ChainDns() }
    }
}
