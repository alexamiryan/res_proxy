// Chains on the home screen (shared/FORMAT.md → Chains): saved chains as pills (tap to switch, hold for rename /
// duplicate / share / reorder / delete) and the active chain's route, Phone → hops → Internet, with each hop editable and removable.
// The proxy and VPN pickers still edit the legacy fields; saving pushes those into the active chain.

import ResProxyCore
import SwiftUI

struct ChainStrip: View {
    @EnvironmentObject var model: AppModel
    @State private var renaming: Chain?
    @State private var sharing: Chain?
    @State private var newName = ""
    @State private var deleting: Chain?
    @State private var reordering = false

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
                        Button { sharing = c } label: { Label("Share…", systemImage: "qrcode") }
                        if s.chains.count > 1 {
                            Button { reordering = true } label: { Label("Reorder chains…", systemImage: "arrow.left.arrow.right") }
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
        .sheet(item: $sharing) { c in ShareChainView(chain: c) }
        .sheet(isPresented: $reordering) { ChainOrderView(chains: s.chains) }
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

/// Drag the chains into the order the strip (and widget, and backups) should show them; Save keeps it.
struct ChainOrderView: View {
    @EnvironmentObject var model: AppModel
    @Environment(\.dismiss) private var dismiss
    @State var chains: [Chain]

    var body: some View {
        NavigationStack {
            List {
                ForEach(chains) { c in
                    HStack {
                        Text(c.name.isEmpty ? "Unnamed" : c.name)
                        Spacer()
                        if c.id == model.settings.activeChain { Text("In use").font(.caption).foregroundStyle(.secondary) }
                    }
                }
                .onMove { chains.move(fromOffsets: $0, toOffset: $1) }
            }
            .environment(\.editMode, .constant(.active))
            .navigationTitle("Reorder chains")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Save") { model.orderChains(chains.map(\.id)); dismiss() }.fontWeight(.semibold)
                }
            }
        }
    }
}

/// The active chain's route. Tapping a hop opens its picker; × removes it.
struct RouteCard: View {
    @EnvironmentObject var model: AppModel
    let onVpn: () -> Void
    let onProxy: () -> Void
    @State private var showDns = false
    @State private var showExit = false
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
            // An exit node goes first, a VPN before the proxy; a VPN together with an exit node isn't supported yet.
            if chain.hop(.EXIT) == nil && chain.hop(.VPN) == nil || chain.hop(.PROXY) == nil {
                Divider().padding(.vertical, 8)
                Menu {
                    if chain.hop(.EXIT) == nil && chain.hop(.VPN) == nil {
                        Button { showExit = true } label: { Label("Tailnet exit node", systemImage: "point.3.connected.trianglepath.dotted") }
                    }
                    if chain.hop(.VPN) == nil && chain.hop(.EXIT) == nil {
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
            // The tailnet runs while this chain is the active one (and ResProxy is on); an exit node needs it.
            Toggle(isOn: Binding(get: { chain.usesTailnet }, set: { v in model.updateActiveChain { $0.tailnet = v } })) {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Tailnet").font(.subheadline)
                    if let note = tailnetNote {
                        Text(note).font(.caption).foregroundStyle(.secondary)
                    }
                }
            }
            .disabled(chain.hop(.EXIT) != nil)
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
            if let note = directNote {
                Text(note).font(.caption).foregroundStyle(.secondary).padding(.top, 8)
            }
        }
        .sheet(isPresented: $showExit) { NavigationStack { ExitNodePicker() } }
        .sheet(isPresented: $showDns) {
            NavigationStack {
                DnsPicker(target: .chain).toolbar {
                    ToolbarItem(placement: .confirmationAction) { Button("Done") { showDns = false } }
                }
            }
        }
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

    private var tailnetNote: String? {
        if chain.hop(.EXIT) != nil { return "On for the exit node" }
        if model.tailnetJoined == nil { return chain.usesTailnet ? "Joins when ResProxy is on (Settings → Tailnet)" : nil }
        if !chain.usesTailnet && s.tailnetNeeded { return "Runs anyway: a site rule's chain uses it" }
        return nil
    }

    /// Direct: only the tailnet (if on) goes through ResProxy, unless something needs all traffic.
    private var directNote: String? {
        guard chain.hops.isEmpty else { return nil }
        if s.directLight {
            if !s.tailnetNeeded {
                return "Nothing goes through ResProxy. Apps use this network directly; its IP is still checked."
            }
            return "Only the tailnet goes through ResProxy. Apps use this network directly; its IP is still checked."
                + (s.dnsAddresses(chain).isEmpty ? "" : " Names go to the tailnet's DNS servers.")
        }
        var why: [String] = []
        if !s.dnsAddresses(chain).isEmpty && s.dnsAddresses(chain) != [ChainDns.tailnet] { why.append("this chain's DNS servers") }
        if s.rules.contains(where: { $0.enabled && !$0.match.isEmpty }) { why.append("site rules") }
        return "All traffic goes through ResProxy because of \(why.joined(separator: " and ")). With Automatic or Tailnet DNS and no site rules it wouldn't."
    }

    private var dnsLabel: String { dnsSummary(s, chain.dns) }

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
            Button {
                switch h.kind {
                case .EXIT: showExit = true
                case .VPN: onVpn()
                case .PROXY: onProxy()
                }
            } label: {
                HStack(spacing: 10) {
                    Image(systemName: icon(h.kind)).frame(width: 28).foregroundStyle(Brand.green)
                    VStack(alignment: .leading, spacing: 1) {
                        Text(kindLabel(h.kind)).font(.caption).foregroundStyle(.secondary)
                        Text(value(h)).font(.headline).lineLimit(1).foregroundStyle(missing(h) ? Brand.down : Color.primary)
                        if h.kind == .PROXY, case let line = balanceLine(h), !line.isEmpty {
                            Text(line).font(.caption)
                                .foregroundStyle(model.balances[h.provider.rawValue]?.errors.isEmpty == false ? Brand.down : Color.secondary)
                        }
                    }
                    Spacer()
                    if let ms = latency(h.kind) {
                        Text(verbatim: "\(ms) ms").font(.caption.monospacedDigit()).foregroundStyle(.secondary)
                    }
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

    /// The hop's round trip, while this chain runs (the proxy's is measured through the hops before it).
    private func latency(_ k: HopKind) -> Int? {
        let st = model.status
        guard model.isActive, st.phase == .CONNECTED, st.chainId == chain.id else { return nil }
        switch k {
        case .EXIT: return st.exitPingMs
        case .VPN: return st.vpnPingMs
        case .PROXY: return st.proxyPingMs
        }
    }

    /// A hop whose VPN is gone (removed elsewhere, e.g. by a backup import): the tunnel refuses it, tap to choose.
    /// Under a proxy hop: an ISP / mobile proxy's own expiry (or how to get it), otherwise what's left on the account.
    private func balanceLine(_ h: Hop) -> String {
        let b = model.balances[h.provider.rawValue]
        if h.proxyType != .RESIDENTIAL {
            let a = model.account(h.provider)
            let list = a.proxies(h.proxyType)
            if let p = list.first(where: { $0.id == h.proxyId }) ?? list.first {
                let at = p.expiresAt > 0 ? p.expiresAt : b?.soonestExpiry(h.proxyType) ?? 0
                if at > 0 { return Providers.describeExpiry(at).prefix(1).uppercased() + Providers.describeExpiry(at).dropFirst() }
                if let hint = Providers.expiryHint(a, type: h.proxyType, expiresAt: at) { return hint }
                if let e = b?.errors.first { return "Expiry unknown: \(e)" }
            }
        }
        return b?.summary() ?? ""
    }

    private func missing(_ h: Hop) -> Bool {
        if h.kind == .EXIT { return model.tailnetJoined == nil || h.exitNode.isEmpty }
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
        case .EXIT:
            if model.tailnetJoined == nil { return (h.exitNodeName.isEmpty ? "Exit node" : h.exitNodeName) + " — set up the tailnet" }
            return h.exitNodeName.isEmpty ? "Choose an exit node" : h.exitNodeName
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
