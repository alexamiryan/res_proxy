// Home: power button and status, saved chains (pills) and the active chain's route (ChainViews.swift), then for a chain
// ending in a proxy its provider (with balance) and location (residential) or IP (ISP / mobile); while connected the
// connection and reputation cards and New IP / Re-check.

import ResProxyCore
import SwiftUI

enum PlaceKind: String, Identifiable { case country, state, city; var id: String { rawValue } }

struct HomeView: View {
    @EnvironmentObject var model: AppModel
    @State private var picking: PlaceKind?
    @State private var showVpn = false
    @State private var showProxyPicker = false
    @State private var showIpPicker = false
    @State private var accountFor: Provider?
    @State private var showAccount = false
    @State private var confirmNewIp = false

    private var s: AppSettings { model.settings }
    private var st: TunnelStatus { model.status }

    /// Tunnel phase, with the system's own VPN state filling in before the tunnel answers.
    private var phase: Phase {
        switch model.vpnState {
        case .connecting, .reasserting: return st.phase == .DISCONNECTED ? .CONNECTING : st.phase
        case .disconnecting, .disconnected, .invalid: return st.phase == .ERROR ? .ERROR : .DISCONNECTED
        default: return st.phase
        }
    }
    /// The proxy is on (the tunnel may also run for the tailnet alone: TAILNET_ONLY, power button off).
    private var active: Bool { phase != .DISCONNECTED && phase != .ERROR && phase != .TAILNET_ONLY && phase != .PAUSED }
    /// The active chain ends in a proxy (account, location, New IP apply).
    private var hasProxy: Bool { s.chain.hop(.PROXY) != nil }

    var body: some View {
        ScrollViewReader { proxy in
        ScrollView {
            VStack(spacing: 0) {
                Spacer().frame(height: 16)
                PowerButton(color: stateColor, busy: phase == .CONNECTING || phase == .ROTATING) { tapPower() }
                    .overlay(alignment: .bottomTrailing) {
                        if active {
                            // Restarts the whole tunnel in the extension; traffic stays blocked until the new IP is checked.
                            Button {
                                UIImpactFeedbackGenerator(style: .light).impactOccurred()
                                model.restartTunnel()
                            } label: {
                                Image(systemName: "arrow.clockwise")
                                    .font(.system(size: 17, weight: .semibold))
                                    .frame(width: 44, height: 44)
                                    .background(Circle().fill(Color(.secondarySystemGroupedBackground)))
                                    .overlay(Circle().stroke(Color.secondary.opacity(0.25)))
                            }
                            .buttonStyle(.plain)
                            .foregroundStyle(Color.accentColor)
                            .accessibilityLabel("Restart tunnel")
                            .offset(x: 40)
                        }
                    }
                Spacer().frame(height: 16)
                Text(phaseLabel).font(.title2.weight(.semibold)).multilineTextAlignment(.center)
                if let age = stale {
                    Text("No answer from the tunnel for \(age) s: what's shown may be out of date.")
                        .font(.subheadline).foregroundStyle(.secondary).multilineTextAlignment(.center).padding(.top, 4)
                }
                if phase == .PAUSED, let until = st.pausedUntil {
                    let d = Date(timeIntervalSince1970: Double(until) / 1000)
                    Text("Apps use your real IP. The proxy comes back at \(d.formatted(date: .omitted, time: .shortened)) (in \(Text(d, style: .relative))). Tap the button to resume now.")
                        .font(.subheadline).foregroundStyle(.secondary).multilineTextAlignment(.center).padding(.top, 4)
                }
                if active {
                    Menu {
                        ForEach(PauseRecord.choices, id: \.self) { m in
                            Button("\(m) minutes") { Task { await model.pause(minutes: m) } }
                        }
                    } label: { Label("Pause", systemImage: "pause.circle").font(.subheadline) }
                    .padding(.top, 4)
                }
                if let m = st.message ?? model.error {
                    Text(m).font(.subheadline).multilineTextAlignment(.center)
                        .foregroundStyle(phase == .CONNECTED && model.error == nil ? Color.accentColor : Brand.down)
                        .padding(.top, 4)
                }
                if active, let w = st.ipWarning {
                    Label(st.light == true ? "Your network's \(w.prefix(1).lowercased() + w.dropFirst())" : "\(w) — traffic is not blocked",
                          systemImage: "exclamationmark.triangle.fill")
                        .font(.subheadline.weight(.medium)).foregroundStyle(Brand.pending)
                        .padding(.top, 4)
                }
                Spacer().frame(height: 20)

                if !model.hasAccount && hasProxy && model.vpnProfiles.isEmpty && model.mullvad == nil {
                    WelcomeCard { open(account: $0) }
                    TailnetHomeCard().padding(.top, 12)
                } else {
                    VStack(spacing: 12) {
                        ChainStrip()
                        RouteCard(onVpn: { showVpn = true }, onProxy: { showProxyPicker = true })
                        mullvadNote
                        if hasProxy {
                            if s.proxyType == .RESIDENTIAL { locationCard } else { ipCard }
                        }
                        TailnetHomeCard()
                        if active {
                            ConnectionCard(status: st)
                            ReputationCard(status: st)
                            HStack(spacing: 12) {
                                if hasProxy {
                                    Button { tapNewIp() } label: { Label("New IP", systemImage: "shuffle").frame(maxWidth: .infinity) }
                                        .disabled(!(phase == .CONNECTED || phase == .PROXY_DOWN) || !canChangeIp)
                                }
                                Button { model.recheck() } label: { Label("Re-check", systemImage: "arrow.clockwise").frame(maxWidth: .infinity) }
                                    .disabled(st.checking || phase != .CONNECTED)
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.large)
                            .modifier(ConfirmTwice(isPresented: $confirmNewIp, title: "Change the kept IP?",
                                                   message: keptMessage) { model.rotate() })
                        }
                    }
                }
                Spacer().frame(height: 24).id("bottom")
            }
            .padding(.horizontal, 16)
            .animation(.default, value: active)
        }
        #if DEBUG
        .onAppear { if ProcessInfo.processInfo.environment["RP_SCROLL"] != nil { proxy.scrollTo("bottom", anchor: .bottom) } }
        #endif
        }
        .groupedBackground()
        .navigationTitle("ResProxy")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .primaryAction) {
                NavigationLink { SettingsView() } label: { Image(systemName: "gearshape") }.accessibilityLabel("Settings")
            }
        }
        .navigationDestination(isPresented: $showAccount) { AccountView(provider: accountFor ?? s.provider) }
        .sheet(item: $picking) { kind in placePicker(kind) }
        .sheet(isPresented: $showVpn) { NavigationStack { VpnPicker() } }
        .sheet(isPresented: $showProxyPicker) {
            NavigationStack {
                ProxyPicker { p in
                    // Not set up yet: open its page once the sheet is gone.
                    showProxyPicker = false
                    DispatchQueue.main.asyncAfter(deadline: .now() + 0.4) { open(account: p) }
                }
            }
        }
        .sheet(isPresented: $showIpPicker) { NavigationStack { IpPicker() } }
        .refreshable { model.refreshStatus(); await model.refreshBalances(force: true) }
        .onAppear { model.startPolling() }
        .task {
            await model.refreshCatalog(s.provider, force: false)
            await model.refreshBalances(force: false)
        }
    }

    // MARK: power

    /// The VPN is on but the tunnel stopped answering status polls (AppModel.statusAge).
    private var stale: Int? { active ? model.statusAge : nil }

    private var stateColor: Color {
        if stale != nil { return Brand.pending }
        switch phase {
        case .CONNECTED: return st.trafficBlocked ? Brand.pending : Brand.connected
        case .CONNECTING, .ROTATING: return Brand.pending
        case .PROXY_DOWN, .ERROR: return Brand.down
        case .DISCONNECTED, .TAILNET_ONLY: return Brand.idle
        case .PAUSED: return Brand.pending
        }
    }

    private var phaseLabel: String {
        if stale != nil { return "Tunnel status unavailable" }
        switch phase {
        case .DISCONNECTED: return "Not connected"
        case .TAILNET_ONLY: return "Proxy off · tailnet on"
        case .CONNECTING: return "Connecting…"
        case .CONNECTED:
            if st.light == true {
                // The node runs only with the chain's tailnet on; "on" once it's logged in and running.
                guard model.settings.tailnet.enabled else { return "Direct" }
                return model.tailnet.status?.running == true ? "Direct · tailnet on" : "Direct · tailnet connecting"
            }
            return !st.trafficBlocked ? "Connected" : st.checking ? "Checking IP · traffic blocked" : "Traffic blocked"
        case .ROTATING: return "Getting a new IP…"
        case .PROXY_DOWN: return (hasProxy ? "Proxy down" : "Connection down") + (st.trafficBlocked ? " · traffic blocked" : " · traffic goes direct")
        case .ERROR: return "Connection failed"
        case .PAUSED: return "Paused · traffic goes direct"
        }
    }

    private func tapPower() {
        UIImpactFeedbackGenerator(style: .medium).impactOccurred()
        if active {
            Task { await model.disconnect() }
        } else if hasProxy && !model.account(s.provider).ready(s.proxyType) {
            open(account: s.provider)
        } else {
            Task { await model.connect() }
        }
    }

    private func open(account p: Provider) { accountFor = p; showAccount = true }

    // MARK: new IP

    /// Residential needs sticky sessions; ISP needs another proxy, mobile a change-IP link or another proxy.
    private var canChangeIp: Bool {
        let a = model.account(s.provider)
        switch s.proxyType {
        case .RESIDENTIAL: return s.connection.sticky
        case .ISP: return a.proxies(.ISP).count > 1
        case .MOBILE:
            return a.proxies(.MOBILE).count > 1 || !(s.selectedProxy(a)?.rotateUrl.trimmingCharacters(in: .whitespaces).isEmpty ?? true)
        }
    }

    private var keptMessage: String {
        "You chose to keep this \(s.proxyType.shortLabel) IP (Settings → Protection → Keep IP). Apps and sites that know it may treat the new one as a different device."
    }

    private func tapNewIp() {
        if s.ipLocked { confirmNewIp = true } else { model.rotate() }
    }

    // MARK: proxy

    private var ipCard: some View {
        let a = model.account(s.provider)
        let sel = s.selectedProxy(a)
        return Card(spacing: 0) {
            CardLabel(s.proxyType == .ISP ? "ISP proxy" : "Mobile proxy").padding(.bottom, 2)
            if let sel {
                PickerRow(label: "IP", value: sel.label) { showIpPicker = true }
                Text(verbatim: StaticProxyInfo.details(sel)).font(.caption).foregroundStyle(.secondary).padding(.bottom, 2)
                if s.ipLocked {
                    Text("Kept: never changed automatically; changing it asks twice.").font(.caption).foregroundStyle(.secondary).padding(.top, 2)
                }
            } else {
                Button { open(account: s.provider) } label: {
                    Text("Add your \(s.provider.label) \(s.proxyType.shortLabel) proxies").frame(maxWidth: .infinity)
                }
                .buttonStyle(.bordered).padding(.vertical, 6)
            }
        }
    }

    // MARK: location

    private var catalog: LocationCatalog { model.catalogs[s.provider] ?? Locations.builtIn() }
    private var country: Place? { catalog.countries.first { $0.code == s.location.country } }
    private var stateOptions: [Place] { country?.states ?? [] }
    /// Geonode without its location API: any state can be typed.
    private var freeStates: Bool { s.provider == .GEONODE && catalog.source == .BUILT_IN }
    private var cityOptions: [Place] {
        if !s.location.state.isEmpty, let st = stateOptions.first(where: { $0.code == s.location.state }) { return st.cities ?? [] }
        // No state chosen: every city in the country.
        var seen = Set<String>()
        return ((country?.cities ?? []) + stateOptions.flatMap { $0.cities ?? [] })
            .filter { seen.insert($0.code).inserted }
            .sorted { $0.name < $1.name }
    }

    private var locationCard: some View {
        let l = s.location
        let showState = !l.country.isEmpty && (!stateOptions.isEmpty || !l.state.isEmpty || freeStates)
        return Card(spacing: 0) {
            CardLabel("Location").padding(.bottom, 2)
            PickerRow(label: "Country", value: l.country.isEmpty ? "Any country" : flagName(l.country, l.countryName.isEmpty ? Locations.countryName(l.country) : l.countryName)) { picking = .country }
            if showState {
                Divider()
                PickerRow(label: "State", value: l.state.isEmpty ? "Any state" : l.stateName) { picking = .state }
            }
            if !l.country.isEmpty {
                Divider()
                PickerRow(label: "City", value: l.city.isEmpty ? "Any city" : l.cityName) { picking = .city }
            }
            if let hint = locationHint {
                Text(hint).font(.caption).foregroundStyle(catalog.error != nil ? Brand.down : .secondary).padding(.top, 6)
            }
        }
    }

    private var locationHint: String? {
        if let e = catalog.error { return e }
        let a = model.account(s.provider)
        if !a.ready(.RESIDENTIAL) { return "Set up your \(s.provider.label) residential login to connect (Settings → Providers)." }
        if s.provider == .IPROYAL && a.apiToken.isEmpty {
            return "Add your IPRoyal residential API token in Settings → Providers to choose from the list of available cities."
        }
        if s.provider == .GEONODE && catalog.source == .BUILT_IN && a.apiLogin.isEmpty {
            return "Add your Geonode login in Settings → Providers to choose from the list of states and cities."
        }
        return nil
    }

    @ViewBuilder private func placePicker(_ kind: PlaceKind) -> some View {
        let l = s.location
        switch kind {
        case .country:
            PlacePicker(title: "Country", any: "Any country", options: catalog.countries, showFlags: true, allowCustom: false) { p in
                model.setLocation(p.map { Location(country: $0.code, countryName: $0.name) } ?? Location())
            }
        case .state:
            PlacePicker(title: "State", any: "Any state", options: stateOptions, showFlags: false, allowCustom: freeStates) { p in
                var n = Location(country: l.country, countryName: l.countryName)
                if let p { n.state = p.code; n.stateName = p.name }
                model.setLocation(n)
            }
        case .city:
            PlacePicker(title: "City", any: "Any city", options: cityOptions, showFlags: false, allowCustom: true) { p in
                var n = l
                n.city = p?.code ?? ""; n.cityName = p?.name ?? ""
                model.setLocation(n)
            }
        }
    }

    // MARK: VPN

    @ViewBuilder private var mullvadNote: some View {
        if s.chainEnabled, case .mullvad = VpnExit.parse(s.vpnExit), let m = model.mullvad, m.device == nil {
            Text(m.signedOut ? "Signed out of Mullvad — log in in Settings → VPN" : "Mullvad: signs in on first connect")
                .font(.caption).foregroundStyle(.secondary)
        }
    }
}

/// 200 pt ring + 150 pt disc with the power glyph; colour animates with the state, spinner while connecting.
struct PowerButton: View {
    let color: Color
    let busy: Bool
    let action: () -> Void
    var body: some View {
        Button(action: action) {
            ZStack {
                Circle().fill(color.opacity(0.15)).frame(width: 200, height: 200)
                Circle().fill(color).frame(width: 150, height: 150)
                    .shadow(color: color.opacity(0.35), radius: 10, y: 4)
                Image(systemName: "power").font(.system(size: 64, weight: .semibold)).foregroundStyle(.white)
                if busy {
                    ProgressView().progressViewStyle(SpinningRing(color: color)).frame(width: 200, height: 200)
                }
            }
        }
        .buttonStyle(.plain)
        .animation(.easeInOut(duration: 0.3), value: color)
        .accessibilityLabel("Connect")
    }
}

/// Indeterminate ring drawn over the power button's outer circle.
struct SpinningRing: ProgressViewStyle {
    let color: Color
    @State private var spin = false
    func makeBody(configuration: Configuration) -> some View {
        Circle().trim(from: 0, to: 0.28)
            .stroke(color, style: StrokeStyle(lineWidth: 4, lineCap: .round))
            .rotationEffect(.degrees(spin ? 360 : 0))
            .animation(.linear(duration: 1).repeatForever(autoreverses: false), value: spin)
            .onAppear { spin = true }
    }
}

/// First run, inline on Home (Android's WelcomeCard).
struct WelcomeCard: View {
    let setUp: (Provider) -> Void
    var body: some View {
        Card(spacing: 12) {
            Text("Get started").font(.headline)
            Text("Add your proxy provider (residential, ISP or mobile proxies):").font(.subheadline)
            VStack(spacing: 8) {
                ForEach(Provider.shown) { p in
                    Button { setUp(p) } label: { Text("Set up \(p.label)").frame(maxWidth: .infinity) }
                }
            }
            .buttonStyle(.bordered).controlSize(.large)
            Divider()
            Text("Or import a backup from another phone or browser:").font(.subheadline)
            NavigationLink { BackupView(startWithImport: true) } label: { Text("Import backup").frame(maxWidth: .infinity) }
                .buttonStyle(.bordered).controlSize(.large)
            Divider()
            Text("Or turn this on, then push from ResProxy on your other phone (Settings → Backup & transfer):").font(.subheadline)
            AcceptConfigsRow()
        }
    }
}

struct ConnectionCard: View {
    let status: TunnelStatus
    @State private var showSpeed = false
    var body: some View {
        let st = status
        Card(spacing: 4) {
            CardLabel(st.light == true ? "Your IP" : "Exit IP")
            Text(st.exitIp ?? (st.checking ? "Detecting…" : "—"))
                .font(.title2.monospaced().weight(.medium)).textSelection(.enabled)
            if let g = st.report?.geo {
                let place = [g.city, g.region, g.country].compactMap { $0 }.filter { !$0.isEmpty }
                Text("\(Locations.flag(g.countryCode))  \(NSOrderedSet(array: place).array.map { "\($0)" }.joined(separator: ", "))").font(.subheadline)
                let net = [g.isp, g.asn, g.connectionType].compactMap { $0 }.filter { !$0.isEmpty }
                if !net.isEmpty { Text(net.joined(separator: " · ")).font(.caption).foregroundStyle(.secondary) }
            }
            if let c = st.chainName { Text((st.hops?.last == HopKind.VPN.rawValue ? "Exit: VPN " : "Through VPN: ") + c).font(.caption).foregroundStyle(Color.accentColor) }
            if st.light == true {
                Text("Apps use this network directly. Only the tailnet goes through ResProxy; the IP is checked after every network switch.")
                    .font(.caption).foregroundStyle(.secondary).padding(.top, 6)
            } else {
            Divider().padding(.vertical, 8)
            HStack {
                Stat(label: "↓ Down", value: "\(formatBytes(st.downBps))/s")
                Spacer()
                Stat(label: "↑ Up", value: "\(formatBytes(st.upBps))/s")
                Spacer()
                Stat(label: "Session", value: formatBytes(st.sessionDown + st.sessionUp))
            }
            HStack {
                let proxy = st.hops?.contains(HopKind.PROXY.rawValue) ?? true
                if st.chainName != nil { Stat(label: "Ping to VPN", value: st.vpnPingMs.map { "\($0) ms" } ?? "—"); Spacer() }
                if proxy {
                    Stat(label: st.chainName != nil ? "Ping to proxy (via VPN)" : "Ping to proxy", value: st.proxyPingMs.map { "\($0) ms" } ?? "—")
                }
                if st.repairs > 0 { Spacer(); Stat(label: "Auto-repairs", value: "\(st.repairs)") }
                if (st.chainName == nil || !proxy) && st.repairs == 0 { Spacer() }
            }
            .padding(.top, 6)
            Button { showSpeed = true } label: {
                Label("Speed test", systemImage: "speedometer").font(.subheadline.weight(.medium))
            }
            .padding(.top, 8)
            }
        }
        .sheet(isPresented: $showSpeed) { NavigationStack { SpeedTestView() } }
    }
}

struct Stat: View {
    let label: String
    let value: String
    var body: some View {
        VStack(alignment: .leading, spacing: 1) {
            Text(label).font(.caption2).foregroundStyle(.secondary)
            Text(value).font(.subheadline.weight(.medium)).monospacedDigit()
        }
    }
}

struct ReputationCard: View {
    let status: TunnelStatus
    @State private var expanded = false

    var body: some View {
        Card(spacing: 8) {
            HStack {
                CardLabel("IP reputation")
                Spacer()
                if status.checking {
                    if status.rotationAttempt > 0 { Text("rotation \(status.rotationAttempt)").font(.caption2).foregroundStyle(.secondary) }
                    ProgressView().controlSize(.small)
                }
            }
            if let r = status.report {
                VerdictBadge(verdict: r.verdict)
                if r.reasons.isEmpty && r.verdict == .CLEAN {
                    Text("No abuse reports, blacklist hits or datacenter flags.").font(.subheadline)
                }
                ForEach(Array(r.reasons.enumerated()), id: \.offset) { _, reason in
                    HStack(alignment: .firstTextBaseline, spacing: 8) {
                        Circle().fill(reason.verdict.color).frame(width: 8, height: 8)
                        Text(reason.text).font(.subheadline)
                    }
                }
                if r.proxyFlags > 0 {
                    Text("Detected as proxy by \(r.proxyFlags) source(s) — normal for residential proxies").font(.caption).foregroundStyle(.secondary)
                }
                Button { withAnimation { expanded.toggle() } } label: {
                    HStack {
                        Text("\(r.results.filter(\.ok).count)/\(r.results.count) sources answered").font(.footnote.weight(.medium))
                        Spacer()
                        Image(systemName: "chevron.down").rotationEffect(.degrees(expanded ? 180 : 0))
                    }
                    .foregroundStyle(.secondary)
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .padding(.top, 4)
                if expanded {
                    ForEach(r.results, id: \.source) { res in
                        VStack(alignment: .leading, spacing: 1) {
                            Text(res.source.label).font(.subheadline.weight(.medium))
                            Text(describe(res)).font(.caption).foregroundStyle(res.ok ? Color.secondary : Brand.down)
                        }
                    }
                }
            } else {
                Text(status.checking ? "Checking…" : "Not checked yet").font(.headline)
            }
        }
    }

    func describe(_ r: SourceResult) -> String {
        if !r.ok { return "Unavailable: \(r.error ?? "failed")" }
        var p: [String] = []
        if let l = r.listed { p.append(l ? "LISTED" : "not listed") }
        if let s = r.score { p.append("score \(s)") }
        if let x = r.riskLabel { p.append("risk \(x)") }
        if let n = r.reports, n > 0 { p.append("\(n) reports") }
        if r.proxy == true { p.append("proxy") }
        if r.vpn == true { p.append("VPN") }
        if r.tor == true { p.append("Tor") }
        if r.datacenter == true { p.append("datacenter") }
        if r.abuser == true { p.append("abuser") }
        if r.recentAbuse == true { p.append("recent abuse") }
        if let t = r.connectionType { p.append(t) }
        if let n = r.note { p.append(n) }
        return p.isEmpty ? "no flags" : p.joined(separator: " · ")
    }
}
