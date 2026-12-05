import ResProxyCore
import SwiftUI

/// Searchable list of countries, states or cities (Android's PlacePickerDialog), shown as a sheet.
/// `nil` = "Any …". With `allowCustom`, typed text that matches nothing can be used as is.
struct PlacePicker: View {
    @Environment(\.dismiss) private var dismiss
    let title: String
    let any: String
    let options: [Place]
    let showFlags: Bool
    let allowCustom: Bool
    let onPick: (Place?) -> Void
    @State private var query = ""

    var body: some View {
        NavigationStack {
            List {
                let q = query.trimmingCharacters(in: .whitespaces)
                if q.isEmpty {
                    row(any, bold: true) { pick(nil) }
                }
                if allowCustom, !q.isEmpty, !options.contains(where: { $0.name.caseInsensitiveCompare(q) == .orderedSame }),
                   let code = Presets.token(q) {
                    row("Use “\(q)”", bold: true) { pick(Place(code: code, name: q)) }
                }
                ForEach(options.filter { q.isEmpty || $0.name.localizedCaseInsensitiveContains(q) || $0.code.caseInsensitiveCompare(q) == .orderedSame }) { p in
                    row(showFlags ? flagName(p.code, p.name) : p.name) { pick(p) }
                }
                if options.isEmpty && !allowCustom {
                    Text("No options available").foregroundStyle(.secondary)
                }
            }
            .listStyle(.plain)
            .searchable(text: $query, placement: .navigationBarDrawer(displayMode: .always))
            .navigationTitle(title)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } } }
        }
    }

    func pick(_ p: Place?) { onPick(p); dismiss() }

    func row(_ text: String, bold: Bool = false, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Text(text).fontWeight(bold ? .semibold : .regular).foregroundStyle(.primary)
                .frame(maxWidth: .infinity, alignment: .leading).contentShape(Rectangle())
        }
    }
}

/// VPN to reach the proxy through (Android's VpnPickerDialog): Off, imported WireGuard profiles, Mullvad countries →
/// cities, and servers when searching.
struct VpnPicker: View {
    @EnvironmentObject var model: AppModel
    @Environment(\.dismiss) private var dismiss
    @State private var query = ""
    @State private var open: Set<String> = []

    var body: some View {
        let s = model.settings
        let q = query.trimmingCharacters(in: .whitespaces)
        List {
            if q.isEmpty {
                Section {
                    PickRow(title: "No VPN", subtitle: "Remove the VPN from this chain", bold: true, selected: !s.chainEnabled) {
                        model.updateSettings { $0.chainEnabled = false }; dismiss()
                    }
                }
                if !model.vpnProfiles.isEmpty {
                    Section("My WireGuard profiles") {
                        ForEach(model.vpnProfiles) { p in
                            PickRow(title: p.name, subtitle: ping(of: p).map { "\($0) ms" }, selected: isSel(.imported(id: p.id))) { choose(.imported(id: p.id)) }
                        }
                    }
                }
            }
            if model.mullvad == nil {
                Section {
                    Text("Add a Mullvad account or import WireGuard configs in Settings → VPN.").font(.footnote).foregroundStyle(.secondary)
                }
            } else {
                Section(model.relays.isEmpty ? "Mullvad (loading servers…)" : "Mullvad") {
                    ForEach(countries(q), id: \.code) { c in
                        PickRow(title: flagName(c.code, c.name), subtitle: countrySubtitle(c), selected: isSel(.mullvad(code: c.code)),
                                trailing: AnyView(expandButton(c.code))) { choose(.mullvad(code: c.code)) }
                        if open.contains(c.code) || q.count >= 3 {
                            ForEach(cities(c.code, q), id: \.loc) { city in
                                PickRow(title: city.name, subtitle: "\(city.servers) server\(city.servers == 1 ? "" : "s")" + (city.ping.map { " · \($0) ms" } ?? ""),
                                        indent: 1, selected: isSel(.mullvad(code: city.loc)),
                                        trailing: AnyView(expandButton(city.loc, label: "Servers"))) { choose(.mullvad(code: city.loc)) }
                                // Each city lists its servers, so phones sharing a Mullvad device can be pinned to different ones.
                                if open.contains(city.loc) || q.count >= 3 {
                                    ForEach(servers(city.loc, q)) { r in
                                        PickRow(title: r.hostname, subtitle: r.city + (r.owned ? " · Mullvad-owned" : "") + (model.pings[r.ipv4].map { " · \($0) ms" } ?? ""),
                                                indent: 2, selected: isSel(.mullvad(code: r.hostname))) { choose(.mullvad(code: r.hostname)) }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        .listStyle(.insetGrouped)
        .modifier(MullvadSearch(enabled: model.mullvad != nil, query: $query))
        .navigationTitle("VPN")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .cancellationAction) { Button("Done") { dismiss() } }
            ToolbarItem(placement: .primaryAction) { NavigationLink("Manage") { VpnSettingsView() } }
        }
        .onAppear(perform: openOnCurrent)
        .task {
            if model.mullvad != nil && model.relays.isEmpty { await model.refreshRelays() }
            openOnCurrent()
            await model.measurePings()
        }
    }

    func expandButton(_ code: String, label: String = "Cities") -> some View {
        Button {
            withAnimation { if open.contains(code) { open.remove(code) } else { open.insert(code) } }
        } label: {
            Image(systemName: "chevron.down").rotationEffect(.degrees(open.contains(code) ? 180 : 0))
                .foregroundStyle(.secondary).frame(width: 36, height: 36).contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityLabel(label)
    }

    /// Opens the picker on the current choice: its country, and its city when a server is picked.
    func openOnCurrent() {
        guard model.settings.chainEnabled, case .mullvad(let code) = VpnExit.parse(model.settings.vpnExit) else { return }
        if let r = model.relays.first(where: { $0.hostname == code }) { open.formUnion([r.countryCode, r.location]) }
        else if let r = model.relays.first(where: { $0.location == code }) { open.insert(r.countryCode) }
    }

    func isSel(_ e: VpnExit) -> Bool { model.settings.chainEnabled && model.settings.vpnExit == e.stringValue }

    func choose(_ e: VpnExit) {
        model.updateSettings { $0.chainEnabled = true; $0.vpnExit = e.stringValue }
        dismiss()
    }

    func ping(of p: VpnProfile) -> Int? {
        guard let c = try? WireGuardConfig.parse(p.config), let h = c.peers.first?.endpointHost else { return nil }
        return model.pings[h]
    }

    func matches(_ r: MullvadRelay, _ q: String) -> Bool {
        q.isEmpty || r.country.localizedCaseInsensitiveContains(q) || r.city.localizedCaseInsensitiveContains(q) || r.hostname.contains(q.lowercased())
    }

    struct Country { let code: String; let name: String; let cities: Int; let servers: Int; let ping: Int? }

    func countrySubtitle(_ c: Country) -> String {
        "\(c.cities) cit\(c.cities == 1 ? "y" : "ies") · \(c.servers) server\(c.servers == 1 ? "" : "s")" + (c.ping.map { " · \($0) ms" } ?? "")
    }

    /// Fastest first once measured, otherwise alphabetical.
    static func order(_ a: (Int?, String), _ b: (Int?, String)) -> Bool {
        switch (a.0, b.0) {
        case let (x?, y?) where x != y: return x < y
        case (_?, nil): return true
        case (nil, _?): return false
        default: return a.1 < b.1
        }
    }

    func countries(_ q: String) -> [Country] {
        let hits = model.relays.filter { matches($0, q) }
        return Dictionary(grouping: hits, by: \.countryCode).map { code, rs in
            Country(code: code, name: rs[0].country, cities: Set(rs.map(\.location)).count, servers: rs.count,
                    ping: rs.compactMap { model.pings[$0.ipv4] }.min())
        }
        .sorted { Self.order(($0.ping, $0.name), ($1.ping, $1.name)) }
    }

    func cities(_ cc: String, _ q: String) -> [(loc: String, name: String, servers: Int, ping: Int?)] {
        let hits = model.relays.filter { $0.countryCode == cc && matches($0, q) }
        return Dictionary(grouping: hits, by: \.location).map { loc, rs in
            (loc, rs[0].city, rs.count, rs.compactMap { model.pings[$0.ipv4] }.min())
        }
        .sorted { Self.order(($0.ping, $0.name), ($1.ping, $1.name)) }
    }

    func servers(_ loc: String, _ q: String) -> [MullvadRelay] {
        model.relays.filter { $0.location == loc && matches($0, q) }
            .sorted { Self.order((model.pings[$0.ipv4], $0.hostname), (model.pings[$1.ipv4], $1.hostname)) }
    }
}

private struct MullvadSearch: ViewModifier {
    let enabled: Bool
    @Binding var query: String
    func body(content: Content) -> some View {
        if enabled {
            content.searchable(text: $query, placement: .navigationBarDrawer(displayMode: .always), prompt: "Search Mullvad countries, cities, servers")
        } else {
            content
        }
    }
}

/// Selectable row: title, optional subtitle, check when selected, optional trailing control (Android's PickRow).
struct PickRow: View {
    let title: String
    var subtitle: String?
    var indent = 0
    var bold = false
    let selected: Bool
    var trailing: AnyView?
    let action: () -> Void

    var body: some View {
        HStack(spacing: 8) {
            Button(action: action) {
                HStack {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(title).fontWeight(bold || selected ? .semibold : .regular).foregroundStyle(.primary)
                        if let subtitle, !subtitle.isEmpty { Text(subtitle).font(.caption).foregroundStyle(.secondary) }
                    }
                    Spacer()
                    if selected { Image(systemName: "checkmark").foregroundStyle(Color.accentColor).accessibilityLabel("Selected") }
                }
                .padding(.leading, CGFloat(indent) * 20)
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            if let trailing { trailing }
        }
    }
}

/// Provider and proxy type (residential / ISP / mobile) for the home screen, from the provider capability table.
/// A type that isn't set up yet opens the provider's page instead.
struct ProxyPicker: View {
    @EnvironmentObject var model: AppModel
    @Environment(\.dismiss) private var dismiss
    let setUp: (Provider) -> Void

    var body: some View {
        let s = model.settings
        List {
            ForEach(Provider.shown) { p in
                let a = model.account(p)
                Section {
                    ForEach(p.types) { t in
                        PickRow(title: t.label, subtitle: subtitle(a, t), selected: s.provider == p && s.proxyType == t) {
                            if a.ready(t) {
                                model.setProxy(p, t)
                                dismiss()
                            } else {
                                setUp(p)
                            }
                        }
                    }
                } header: {
                    Text(p.label)
                } footer: {
                    if let b = model.balances[p.rawValue], !b.summary().isEmpty { Text(b.summary()) }
                }
            }
        }
        .listStyle(.insetGrouped)
        .navigationTitle("Proxy")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .cancellationAction) { Button("Done") { dismiss() } }
            ToolbarItem(placement: .primaryAction) { NavigationLink("Manage") { ProvidersView() } }
        }
    }

    func subtitle(_ a: Account, _ t: ProxyType) -> String {
        if t == .RESIDENTIAL {
            return a.ready(t) ? Presets.baseUsername(a.provider, a.username) : "Not set up — tap to add your login"
        }
        let n = a.proxies(t).count
        return n == 0 ? "No proxies yet — tap to add them" : "\(n) prox\(n == 1 ? "y" : "ies")"
    }
}

/// The ISP / mobile proxy (IP) to use: label, address, country, expiry. A kept IP (Settings → Protection) is only
/// switched after two confirmations.
struct IpPicker: View {
    @EnvironmentObject var model: AppModel
    @Environment(\.dismiss) private var dismiss
    @State private var pending: String?
    @State private var confirm = false

    var body: some View {
        let s = model.settings
        let a = model.account(s.provider)
        let sel = s.selectedProxy(a)?.id
        List {
            Section {
                ForEach(a.proxies(s.proxyType)) { p in
                    PickRow(title: p.label, subtitle: StaticProxyInfo.details(p), selected: p.id == sel) {
                        if p.id == sel {
                            dismiss()
                        } else if s.ipLocked {
                            pending = p.id
                            confirm = true
                        } else {
                            model.selectProxy(p.id)
                            dismiss()
                        }
                    }
                }
            } footer: {
                if s.ipLocked { Text("This IP is kept (Settings → Protection → Keep IP): switching asks twice.") }
            }
        }
        .listStyle(.insetGrouped)
        .modifier(ConfirmTwice(isPresented: $confirm, title: "Switch to another IP?",
                               message: "You chose to keep this \(s.proxyType.shortLabel) IP. Apps and sites that know it may treat the new one as a different device.") {
            if let id = pending { model.selectProxy(id) }
            pending = nil
            dismiss()
        })
        .navigationTitle(s.proxyType == .ISP ? "ISP proxy" : "Mobile proxy")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .cancellationAction) { Button("Done") { dismiss() } }
            ToolbarItem(placement: .primaryAction) { NavigationLink("Manage") { AccountView(provider: s.provider) } }
        }
    }
}

enum StaticProxyInfo {
    /// "1.2.3.4:12324 · 🇺🇸  United States · expires in 2 days".
    static func details(_ p: StaticProxy, now: Int64 = nowMs()) -> String {
        var parts: [String] = []
        if p.label != p.host || p.name.isEmpty { parts.append(p.address) }
        let c = p.country.trimmingCharacters(in: .whitespaces)
        if !c.isEmpty { parts.append(c.count == 2 ? flagName(c, Locations.countryName(c)) : c) }
        if p.expiresAt > 0 { parts.append(Providers.describeExpiry(p.expiresAt, now: now)) }
        if p.type == .MOBILE && !p.rotateUrl.trimmingCharacters(in: .whitespaces).isEmpty { parts.append("change-IP link") }
        return parts.joined(separator: " · ")
    }
}

/// Two confirmations in a row before an action (changing a kept IP): a dialog, then an alert. The alert hangs on a
/// background view and is presented after the dialog has gone.
struct ConfirmTwice: ViewModifier {
    @Binding var isPresented: Bool
    let title: String
    let message: String
    let action: () -> Void
    @State private var second = false

    func body(content: Content) -> some View {
        content
            .confirmationDialog(title, isPresented: $isPresented, titleVisibility: .visible) {
                Button("Continue", role: .destructive) {
                    DispatchQueue.main.asyncAfter(deadline: .now() + 0.4) { second = true }
                }
                Button("Cancel", role: .cancel) {}
            } message: {
                Text(message)
            }
            .background(
                Color.clear.alert("Change the IP for sure?", isPresented: $second) {
                    Button("Change IP", role: .destructive) { action() }
                    Button("Keep this IP", role: .cancel) {}
                } message: {
                    Text("The current IP may not come back once it's changed.")
                }
            )
    }
}
