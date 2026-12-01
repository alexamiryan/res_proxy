// Settings → Providers: each provider with its proxy types and balance, and a page per provider (Android's
// AccountScreen): residential login, ISP and mobile proxy lists (paste many lines, edit, delete), API credentials,
// "Refresh from provider" (mobileproxy.space) and the balance.

import ResProxyCore
import SwiftUI
import UniformTypeIdentifiers

struct ProvidersView: View {
    @EnvironmentObject var model: AppModel

    var body: some View {
        let s = model.settings
        List {
            Section {
                ForEach(Provider.shown) { p in
                    NavigationLink {
                        AccountView(provider: p)
                    } label: {
                        SettingLabel(title: p.label + (p == s.provider ? " · in use" : ""), subtitle: summary(p), icon: "person.crop.circle.fill")
                    }
                }
            } footer: {
                Text("Residential proxies rotate through many home IPs. ISP proxies are static IPs you rent. Mobile proxies are 4G/5G modems whose IP changes on request. With API access ResProxy shows balances and expiry dates and warns when they run low.")
            }
        }
        .navigationTitle("Providers")
        .task { await model.refreshBalances(force: false) }
        .refreshable { await model.refreshBalances(force: true) }
    }

    func summary(_ p: Provider) -> String {
        let a = model.account(p)
        let types = p.types.map { t -> String in
            if t == .RESIDENTIAL { return a.ready(t) ? "Residential ✓" : "Residential: not set up" }
            return "\(t.shortLabel): \(a.proxies(t).count)"
        }.joined(separator: " · ")
        let bal = model.balances[p.rawValue]?.summary() ?? ""
        return bal.isEmpty ? types : types + "\n" + bal
    }
}

/// One provider's page. Login and API fields are saved with Save; proxy list edits save right away.
struct AccountView: View {
    @EnvironmentObject var model: AppModel
    @Environment(\.dismiss) private var dismiss
    let provider: Provider
    @State private var a = Account(provider: .IPROYAL)
    @State private var loaded = false
    @State private var editing: StaticProxy?
    @State private var pasteType: ProxyType?
    /// "Load from file": which list the picked text / CSV file goes into, and the result shown afterwards.
    @State private var fileType: ProxyType?
    @State private var importingFile = false
    @State private var fileMsg: String?
    @State private var refreshing = false
    @State private var refreshMsg: String?
    @State private var balanceBusy = false

    private var stored: Account { model.account(provider) }

    var body: some View {
        Form {
            if provider.hasResidential {
                Section {
                    TextField("Proxy username", text: $a.username)
                        .textInputAutocapitalization(.never).autocorrectionDisabled()
                        .onChange(of: a.username) { v in fillFromLine(v) }
                    SecretField(title: "Proxy password", text: $a.password, secure: true)
                } header: {
                    Text("Residential")
                } footer: {
                    if a.username.contains("@") {
                        Text("This looks like your website login email. The proxy username is a different, generated value.").foregroundStyle(Brand.down)
                    } else {
                        Text(provider.loginHint + " You can also paste the whole proxy line (host:port:username:password).")
                    }
                }
            }
            ForEach(provider.types.filter { $0 != .RESIDENTIAL }) { t in
                proxySection(t)
            }
            apiSection
            if stored.hasBalanceApi { balanceSection }
            Section {
                Button {
                    saveFields()
                    adoptIfNeeded()
                    Task { await model.refreshBalances(force: true, only: provider) }
                    dismiss()
                } label: { Text("Save").frame(maxWidth: .infinity).fontWeight(.semibold) }
                .disabled(!a.username.trimmingCharacters(in: .whitespaces).isEmpty && a.password.isEmpty)
            } footer: { Text("Stored encrypted on this device only.") }
        }
        .navigationTitle(provider.label)
        .onAppear { if !loaded { a = stored; loaded = true } }
        .onDisappear { adoptIfNeeded() }
        .sheet(item: $editing) { p in
            NavigationStack {
                ProxyEditor(proxy: p) { saved in
                    model.updateAccount(provider) { acc in
                        if let i = acc.proxies.firstIndex(where: { x in x.id == saved.id }) { acc.proxies[i] = saved } else { acc.proxies.append(saved) }
                    }
                }
            }
        }
        .fileImporter(isPresented: $importingFile, allowedContentTypes: [.plainText, .commaSeparatedText, .tabSeparatedText, .text]) { result in
            guard let t = fileType else { return }
            fileType = nil
            fileMsg = loadFile(result, type: t)
        }
        .alert(fileMsg ?? "", isPresented: Binding(get: { fileMsg != nil }, set: { shown in if !shown { fileMsg = nil } })) {
            Button("OK", role: .cancel) {}
        }
        .sheet(item: $pasteType) { t in
            NavigationStack {
                PasteProxiesView(provider: provider, type: t) { list in
                    model.updateAccount(provider) { acc in acc.proxies = Providers.addProxies(acc.proxies, list) }
                }
            }
        }
    }

    // MARK: proxy lists

    /// Reads a text / CSV file with one proxy per line into the [type] list; returns the message to show.
    private func loadFile(_ result: Result<URL, Error>, type: ProxyType) -> String {
        switch result {
        case .failure(let e):
            return "Couldn't open the file: \(e.localizedDescription)"
        case .success(let url):
            let scoped = url.startAccessingSecurityScopedResource()
            defer { if scoped { url.stopAccessingSecurityScopedResource() } }
            guard let data = try? Data(contentsOf: url) else { return "Couldn't read \(url.lastPathComponent)." }
            if data.count > 1 << 20 { return "The file is larger than 1 MB." }
            let text = String(decoding: data, as: UTF8.self)
            let list = Providers.parseProxyList(text, provider: provider, type: type)
            if list.isEmpty { return "No proxies found in \(url.lastPathComponent) (one per line: host:port:username:password, or CSV)." }
            model.updateAccount(provider) { acc in acc.proxies = Providers.addProxies(acc.proxies, list) }
            return "Loaded \(list.count) \(type.label) prox\(list.count == 1 ? "y" : "ies")."
        }
    }

    @ViewBuilder private func proxySection(_ t: ProxyType) -> some View {
        let list = stored.proxies(t)
        let s = model.settings
        let sel = s.provider == provider && s.proxyType == t ? s.selectedProxy(stored)?.id : nil
        Section {
            ForEach(list) { p in
                Button { editing = p } label: {
                    HStack {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(p.label).foregroundColor(Color(.label))
                            Text(StaticProxyInfo.details(p)).font(.caption).foregroundColor(Color(.secondaryLabel))
                        }
                        Spacer()
                        if p.id == sel { Image(systemName: "checkmark").foregroundStyle(Color.accentColor).accessibilityLabel("In use") }
                    }
                    .contentShape(Rectangle())
                }
            }
            .onDelete { idx in
                let ids = Set(idx.map { list[$0].id })
                model.updateAccount(provider) { acc in acc.proxies.removeAll { x in ids.contains(x.id) } }
            }
            Button { pasteType = t } label: { Label("Add proxies…", systemImage: "plus") }
            Button { fileType = t; importingFile = true } label: { Label("Load from file…", systemImage: "doc") }
            if provider.canImportProxies && t == .MOBILE {
                Button { refresh() } label: {
                    HStack {
                        Label("Refresh from provider", systemImage: "arrow.clockwise")
                        if refreshing { Spacer(); ProgressView() }
                    }
                }
                .disabled(refreshing || a.apiToken.trimmingCharacters(in: .whitespaces).isEmpty)
            }
        } header: {
            Text(t == .ISP ? "ISP proxies" : "Mobile proxies")
        } footer: {
            VStack(alignment: .leading, spacing: 4) {
                if let m = refreshMsg, provider.canImportProxies && t == .MOBILE { Text(m) }
                Text(proxyFooter(t))
            }
        }
    }

    private func proxyFooter(_ t: ProxyType) -> String {
        switch (provider, t) {
        case (.IPROYAL, .ISP):
            return "Paste the lines from your IPRoyal order (ISP → Orders), e.g. ip:12323:user:pass. Each line is one static IP; New IP switches to the next one."
        case (.IPROYAL, .MOBILE):
            return "Paste the line from your IPRoyal mobile order; add its rotation link after a space so New IP can ask the modem for a new IP."
        case (.MOBILEPROXY, .MOBILE):
            return "Refresh from provider imports your proxies with their change-IP links and expiry (needs the API token below). Proxies you add by hand are kept."
        case (_, .ISP):
            return "One static IP per line: host:port:user:pass."
        default:
            return "One proxy per line; a change-IP link may follow after a space."
        }
    }

    private func refresh() {
        saveFields()
        refreshing = true
        refreshMsg = nil
        Task {
            do {
                let n = try await model.refreshProxies(provider)
                refreshMsg = "\(provider.label) lists \(n) prox\(n == 1 ? "y" : "ies")."
                await model.refreshBalances(force: true, only: provider)
            } catch {
                refreshMsg = error.localizedDescription
            }
            refreshing = false
        }
    }

    // MARK: API

    @ViewBuilder private var apiSection: some View {
        switch provider {
        case .IPROYAL:
            Section {
                SecretField(title: "Residential API token", text: $a.apiToken, secure: true)
                SecretField(title: "Main API token", text: $a.apiToken2, secure: true)
            } header: { Text("API (optional)") } footer: {
                Text("Residential API token (dashboard → Residential → API): lists of states and cities, and the traffic left. Main API token (dashboard → Settings → API): your ISP and mobile orders and when they expire.")
            }
        case .GEONODE:
            Section {
                SecretField(title: "Dashboard login (email)", text: $a.apiLogin)
                SecretField(title: "Dashboard password", text: $a.apiPassword, secure: true)
            } header: { Text("API (optional)") } footer: {
                Text("Geonode's API uses your dashboard login (the email and password for app.geonode.com) for the list of states and cities and the traffic used. Without it you can still pick any country and type a state or city.")
            }
        case .MOBILEPROXY:
            Section {
                SecretField(title: "API token", text: $a.apiToken, secure: true)
            } header: { Text("API") } footer: {
                Text("From mobileproxy.space → API. Imports your proxies and shows your balance and when each proxy expires.")
            }
        case .GENERIC:
            EmptyView()
        }
    }

    // MARK: balance

    private var balanceSection: some View {
        let b = model.balances[provider.rawValue]
        return Section {
            if let b {
                let line = b.summary()
                if !line.isEmpty && b.errors.first != line { Text(line) }
                ForEach(b.errors, id: \.self) { e in Text(e).font(.footnote).foregroundStyle(Brand.down) }
                if b.fetchedAt > 0 {
                    (Text("Updated ") + Text(Date(timeIntervalSince1970: TimeInterval(b.fetchedAt) / 1000), style: .relative) + Text(" ago"))
                        .font(.caption).foregroundStyle(.secondary)
                }
            } else {
                Text("Not checked yet").foregroundStyle(.secondary)
            }
            Button {
                balanceBusy = true
                Task { await model.refreshBalances(force: true, only: provider); balanceBusy = false }
            } label: {
                HStack {
                    Label("Check now", systemImage: "arrow.clockwise")
                    if balanceBusy { Spacer(); ProgressView() }
                }
            }
            .disabled(balanceBusy)
        } header: { Text("Balance") } footer: {
            Text("Checked about hourly. Alerts: Settings → Protection.")
        }
    }

    // MARK: saving

    /// Login and API fields from this page onto the stored account (its proxy list is edited in place).
    private func saveFields() {
        var x = model.account(provider)
        x.username = a.username
        x.password = a.password
        x.apiToken = a.apiToken
        x.apiToken2 = a.apiToken2
        x.apiLogin = a.apiLogin
        x.apiPassword = a.apiPassword
        model.saveAccount(x)
    }

    /// The selected provider / type can't connect and this one can: use this one.
    private func adoptIfNeeded() {
        let s = model.settings
        guard !model.account(s.provider).ready(s.proxyType) else { return }
        let acc = model.account(provider)
        if let t = provider.types.first(where: { acc.ready($0) }) { model.setProxy(provider, t) }
    }

    /// A whole proxy line pasted into the username field fills username, password and gateway.
    private func fillFromLine(_ v: String) {
        guard v.contains(":"), let line = Presets.parseProxyLine(v) else { return }
        a.username = line.username
        a.password = line.password
        if let h = line.host, let p = line.port {
            model.updateSettings {
                var gw = $0.connection.gateways
                gw[provider.rawValue] = Gateway(host: h, port: p)
                $0.connection.gateways = gw
                if let pr = line.protocol { $0.connection.protocol = pr }
            }
        }
    }
}

/// Edit one ISP / mobile proxy.
struct ProxyEditor: View {
    @Environment(\.dismiss) private var dismiss
    let proxy: StaticProxy
    let onSave: (StaticProxy) -> Void
    @State private var p = StaticProxy()
    @State private var http = ""
    @State private var socks = ""
    @State private var loaded = false

    var body: some View {
        Form {
            Section {
                TextField("Name (optional)", text: $p.name)
                TextField("Host", text: $p.host).textInputAutocapitalization(.never).autocorrectionDisabled().keyboardType(.URL)
                LabeledContent("HTTP port") {
                    TextField("none", text: $http).keyboardType(.numberPad).multilineTextAlignment(.trailing).frame(maxWidth: 100)
                }
                LabeledContent("SOCKS5 port") {
                    TextField("none", text: $socks).keyboardType(.numberPad).multilineTextAlignment(.trailing).frame(maxWidth: 100)
                }
            }
            Section("Login") {
                TextField("Username", text: $p.username).textInputAutocapitalization(.never).autocorrectionDisabled()
                SecretField(title: "Password", text: $p.password, secure: true)
            }
            Section {
                TextField("Country code (e.g. US)", text: $p.country).textInputAutocapitalization(.characters).autocorrectionDisabled()
                if p.type == .MOBILE {
                    TextField("Change-IP link", text: $p.rotateUrl).textInputAutocapitalization(.never).autocorrectionDisabled().keyboardType(.URL)
                }
            } footer: {
                VStack(alignment: .leading, spacing: 4) {
                    if p.expiresAt > 0 { Text("The provider says: \(Providers.describeExpiry(p.expiresAt)).") }
                    if !p.remoteId.isEmpty { Text("Imported from the provider: Refresh from provider updates it.") }
                }
            }
        }
        .navigationTitle(p.type == .ISP ? "ISP proxy" : "Mobile proxy")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
            ToolbarItem(placement: .confirmationAction) {
                Button("Save") {
                    var x = p
                    x.host = x.host.trimmingCharacters(in: .whitespaces)
                    x.country = x.country.trimmingCharacters(in: .whitespaces)
                    x.rotateUrl = x.rotateUrl.trimmingCharacters(in: .whitespaces)
                    x.httpPort = port(http)
                    x.socksPort = port(socks)
                    onSave(x)
                    dismiss()
                }
                .disabled(p.host.trimmingCharacters(in: .whitespaces).isEmpty || (port(http) == 0 && port(socks) == 0))
            }
        }
        .onAppear {
            guard !loaded else { return }
            p = proxy
            http = proxy.httpPort > 0 ? String(proxy.httpPort) : ""
            socks = proxy.socksPort > 0 ? String(proxy.socksPort) : ""
            loaded = true
        }
    }

    private func port(_ s: String) -> Int {
        let n = Int(String(s.filter(\.isNumber).prefix(5))) ?? 0
        return (1...65535).contains(n) ? n : 0
    }
}

/// Paste many proxy lines at once (FORMAT.md paste rules); shows what was recognized before adding.
struct PasteProxiesView: View {
    @Environment(\.dismiss) private var dismiss
    let provider: Provider
    let type: ProxyType
    let onAdd: ([StaticProxy]) -> Void
    @State private var text = ""

    var body: some View {
        let parsed = Providers.parseProxyList(text, provider: provider, type: type)
        Form {
            Section {
                TextEditor(text: $text)
                    .font(.system(.footnote, design: .monospaced))
                    .frame(minHeight: 160)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                Button {
                    if let t = UIPasteboard.general.string { text += (text.isEmpty || text.hasSuffix("\n") ? "" : "\n") + t }
                } label: { Label("Paste from clipboard", systemImage: "doc.on.clipboard") }
            } header: { Text("One proxy per line") } footer: {
                Text("host:port:username:password, username:password@host:port or socks5://username:password@host:port. A change-IP link (http…) may follow after a space." +
                     (provider == .IPROYAL && type == .ISP ? " IPRoyal ISP: the HTTP (12323) and SOCKS5 (12324) ports are both filled in." : ""))
            }
            if !parsed.isEmpty {
                Section {
                    ForEach(Array(parsed.enumerated()), id: \.offset) { _, p in
                        VStack(alignment: .leading, spacing: 2) {
                            Text(verbatim: p.address)
                            Text(verbatim: describe(p)).font(.caption).foregroundStyle(.secondary)
                        }
                    }
                } header: { Text(verbatim: "Recognized: \(parsed.count)") }
            }
        }
        .navigationTitle("Add \(type == .ISP ? "ISP" : "mobile") proxies")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
            ToolbarItem(placement: .confirmationAction) {
                Button("Add") { onAdd(parsed); dismiss() }.disabled(parsed.isEmpty)
            }
        }
    }

    private func describe(_ p: StaticProxy) -> String {
        var parts: [String] = []
        if p.httpPort > 0 { parts.append("HTTP \(p.httpPort)") }
        if p.socksPort > 0 { parts.append("SOCKS5 \(p.socksPort)") }
        if !p.username.isEmpty { parts.append("user \(p.username)") }
        if !p.rotateUrl.isEmpty { parts.append("change-IP link") }
        return parts.joined(separator: " · ")
    }
}
