// DNS (shared/FORMAT.md → Chains, dnsServers): Settings → DNS keeps the saved servers (DoH, DoT, plain) and the
// default DNS; each chain uses the default, the exit's own (Automatic) or its own pick from the saved servers.

import ResProxyCore
import SwiftUI

extension DnsServer.Kind {
    var label: String {
        switch self {
        case .DOH: return "DNS over HTTPS"
        case .DOT: return "DNS over TLS"
        case .TCP: return "Plain DNS (TCP)"
        }
    }
}

/// What the tailnet's DNS settings are, as far as the tunnel last saw them.
@MainActor func tailnetDnsSubtitle(_ model: AppModel) -> String {
    guard model.tailnetJoined != nil else { return "Set up the tailnet to use it (Settings → Tailnet)" }
    guard let st = model.tailnet.status, st.running else { return "Your tailnet's nameservers and split DNS" }
    var parts: [String] = []
    if !st.dnsServers.isEmpty { parts.append(st.dnsServers.joined(separator: ", ")) }
    if !st.dnsDomains.isEmpty { parts.append("split DNS: " + st.dnsDomains.joined(separator: ", ")) }
    return parts.isEmpty ? "No nameservers set in the tailnet: the exit resolves" : parts.joined(separator: " · ")
}

func dnsSummary(_ s: AppSettings, _ d: ChainDns) -> String {
    switch d.mode {
    case .DEFAULT: return "Default (" + dnsSummary(s, s.dns) + ")"
    case .AUTO: return "Automatic"
    case .TAILNET: return "Tailnet DNS"
    case .CUSTOM:
        let names = d.servers.compactMap { id in s.dnsServers.first { $0.id == id }?.name ?? (DnsServer.kind(id) != nil ? id : nil) }
        return names.isEmpty ? "Automatic" : names.joined(separator: ", ")
    }
}

/// Settings → DNS: the saved servers and the default DNS.
struct DnsSettingsView: View {
    @EnvironmentObject var model: AppModel
    @State private var editing: DnsServer?
    @State private var deleting: DnsServer?

    private var s: AppSettings { model.settings }

    var body: some View {
        Form {
            Section {
                NavigationLink { DnsPicker(target: .global) } label: {
                    SettingLabel(title: "Default DNS", subtitle: dnsSummary(s, s.dns), icon: "globe")
                }
            } footer: {
                Text("Used by every chain set to Default. Automatic: the proxy resolves names, a VPN uses its own DNS, an exit node 1.1.1.1 through it.")
            }
            Section {
                ForEach(s.dnsServers) { d in
                    Button { editing = d } label: {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(d.name.isEmpty ? d.address : d.name).foregroundStyle(.primary)
                            Text(verbatim: (d.kind?.label ?? "Not a valid address") + " · " + d.address)
                                .font(.caption).foregroundStyle(d.kind == nil ? Brand.down : Color.secondary).lineLimit(1)
                        }
                    }
                    .swipeActions { Button("Delete", role: .destructive) { deleting = d } }
                }
                Menu {
                    Button("Custom…") { editing = DnsServer(name: "", address: "") }
                    ForEach(DnsServer.presets.filter { p in !s.dnsServers.contains { $0.address == p.address } }, id: \.address) { p in
                        Button(p.name) { model.updateSettings { $0.dnsServers.append(DnsServer(name: p.name, address: p.address)) } }
                    }
                } label: { Label("Add a server", systemImage: "plus.circle") }
            } header: { Text("Saved servers") } footer: {
                Text("https://… for DNS over HTTPS, tls://host for DNS over TLS (port 853), or an IP for plain DNS over TCP. Queries always go through the chain.")
            }
        }
        .navigationTitle("DNS")
        .navigationBarTitleDisplayMode(.inline)
        .sheet(item: $editing) { d in NavigationStack { DnsServerEditor(server: d) } }
        .alert("Delete “\(deleting?.name ?? "")”?", isPresented: Binding(get: { deleting != nil }, set: { if !$0 { deleting = nil } })) {
            Button("Delete", role: .destructive) { if let d = deleting { model.updateSettings { $0.removeDnsServer(d.id) } } }
            Button("Cancel", role: .cancel) {}
        } message: { Text(deleteMessage) }
    }

    private var deleteMessage: String {
        guard let d = deleting else { return "" }
        let u = s.usersOfDnsServer(d.id)
        var users = u.chains
        if u.global { users.insert("Default DNS", at: 0) }
        return users.isEmpty ? "No chain uses it." : "Used by: \(users.joined(separator: ", ")). They stop using it (Automatic if it was their only server)."
    }
}

struct DnsServerEditor: View {
    @EnvironmentObject var model: AppModel
    @Environment(\.dismiss) private var dismiss
    let server: DnsServer
    @State private var name = ""
    @State private var address = ""
    @State private var loaded = false

    private var isNew: Bool { !model.settings.dnsServers.contains { $0.id == server.id } }
    private var kind: DnsServer.Kind? { DnsServer.kind(address.trimmingCharacters(in: .whitespaces)) }

    var body: some View {
        Form {
            Section {
                TextField("Name", text: $name)
                TextField("https://… · tls://host · IP", text: $address)
                    .textInputAutocapitalization(.never).autocorrectionDisabled().keyboardType(.URL)
            } footer: {
                if address.isEmpty {
                    Text("For example https://dns.quad9.net/dns-query, tls://dns.quad9.net or 9.9.9.9")
                } else if let k = kind {
                    Text(k.label)
                } else {
                    Text("Use https://…, tls://host[:port] or an IP address (a bare name would need DNS itself)").foregroundStyle(Brand.down)
                }
            }
        }
        .navigationTitle(isNew ? "Add DNS server" : "DNS server")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
            ToolbarItem(placement: .confirmationAction) {
                Button("Save") { save(); dismiss() }.disabled(kind == nil)
            }
        }
        .onAppear {
            guard !loaded else { return }
            loaded = true
            name = server.name; address = server.address
        }
    }

    private func save() {
        let a = address.trimmingCharacters(in: .whitespaces)
        let n = name.trimmingCharacters(in: .whitespaces)
        model.updateSettings { s in
            if let i = s.dnsServers.firstIndex(where: { $0.id == server.id }) {
                s.dnsServers[i].name = n; s.dnsServers[i].address = a
            } else {
                s.dnsServers.append(DnsServer(id: server.id, name: n, address: a))
            }
        }
    }
}

/// Picks the DNS of the default (`.global`) or of the active chain: mode, then saved servers in order.
struct DnsPicker: View {
    enum Target { case global, chain }
    @EnvironmentObject var model: AppModel
    let target: Target

    private var s: AppSettings { model.settings }
    private var current: ChainDns { target == .global ? s.dns : s.chain.dns }

    var body: some View {
        Form {
            Section {
                if target == .chain {
                    row("Default", subtitle: dnsSummary(s, s.dns), on: current.mode == .DEFAULT) { set(ChainDns(mode: .DEFAULT)) }
                }
                row("Automatic", subtitle: "The exit resolves names", on: current.mode == .AUTO) { set(ChainDns(mode: .AUTO)) }
                row("Tailnet DNS", subtitle: tailnetDnsSubtitle(model), on: current.mode == .TAILNET) { set(ChainDns(mode: .TAILNET)) }
            } footer: {
                Text("Tailnet DNS uses your tailnet's DNS settings (Tailscale admin console → DNS): split DNS domains go to their servers, everything else to its nameservers, or the exit resolves when it has none. Servers in the tailnet are asked through it, the rest through the chain.")
            }
            Section {
                if s.dnsServers.isEmpty {
                    Text("No saved servers yet.").foregroundStyle(.secondary)
                }
                ForEach(s.dnsServers) { d in
                    let i = current.mode == .CUSTOM ? current.servers.firstIndex(of: d.id) : nil
                    Button { toggle(d.id) } label: {
                        HStack {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(d.name.isEmpty ? d.address : d.name).foregroundStyle(.primary)
                                Text(verbatim: d.address).font(.caption).foregroundStyle(.secondary).lineLimit(1)
                            }
                            Spacer()
                            if let i {
                                Text("\(i + 1)").font(.caption.weight(.bold)).foregroundStyle(.white)
                                    .frame(width: 22, height: 22).background(Brand.green, in: Circle())
                            }
                        }
                        .contentShape(Rectangle())
                    }
                    .disabled(d.kind == nil)
                }
                NavigationLink("Manage servers") { DnsSettingsView() }
            } header: { Text("Custom: tap servers in the order to ask them") } footer: {
                Text("The first server is asked first; the next ones only if it doesn't answer. Queries go through the chain.")
            }
        }
        .navigationTitle(target == .global ? "Default DNS" : "DNS for “\(s.chain.name)”")
        .navigationBarTitleDisplayMode(.inline)
    }

    private func row(_ title: String, subtitle: String, on: Bool, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text(title).foregroundStyle(.primary)
                    Text(subtitle).font(.caption).foregroundStyle(.secondary)
                }
                Spacer()
                if on { Image(systemName: "checkmark").foregroundStyle(Brand.green) }
            }
            .contentShape(Rectangle())
        }
    }

    private func toggle(_ id: String) {
        var list = current.mode == .CUSTOM ? current.servers : []
        if let i = list.firstIndex(of: id) { list.remove(at: i) } else { list.append(id) }
        set(list.isEmpty ? ChainDns(mode: target == .chain ? .DEFAULT : .AUTO) : ChainDns(mode: .CUSTOM, servers: list))
    }

    private func set(_ d: ChainDns) {
        switch target {
        case .global: model.updateSettings { $0.dns = d.mode == .DEFAULT ? ChainDns(mode: .AUTO) : d }
        case .chain: model.updateActiveChain { $0.dns = d }
        }
    }
}
