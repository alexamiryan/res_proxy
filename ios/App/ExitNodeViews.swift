// Tailnet exit nodes as the first hop of a chain (shared/FORMAT.md → Chains, EXIT). The list comes from the running
// tunnel's tailnet node (the last one is kept for when it isn't running). Choosing one only sets this iPhone's own
// exit-node setting while a chain uses it: nothing in the tailnet changes.

import ResProxyCore
import SwiftUI

struct ExitNodePicker: View {
    @EnvironmentObject var model: AppModel
    @Environment(\.dismiss) private var dismiss
    @State private var search = ""
    @State private var loading = false

    private var current: String { model.settings.chain.hop(.EXIT)?.exitNode ?? "" }

    private var filtered: [TailnetExitNode] {
        let q = search.trimmingCharacters(in: .whitespaces).lowercased()
        guard !q.isEmpty else { return model.exitNodes }
        return model.exitNodes.filter { "\($0.label) \($0.name) \($0.country) \($0.city)".lowercased().contains(q) }
    }

    var body: some View {
        List {
            if model.tailnetJoined == nil {
                Section {
                    Text("Exit nodes are devices of your tailnet. Set up the tailnet first (Settings → Tailnet).")
                        .foregroundStyle(.secondary)
                }
            } else if let note = model.exitNodesNote {
                Section { Text(note).font(.footnote).foregroundStyle(.secondary) }
            }
            let own = filtered.filter { !$0.mullvad }
            let mullvad = model.exitNodes.filter(\.mullvad)
            let searching = !search.trimmingCharacters(in: .whitespaces).isEmpty
            if !mullvad.isEmpty && !searching {
                // As in Tailscale's app: Mullvad (the tailnet's add-on, hundreds of nodes) behind one row at the top.
                Section {
                    NavigationLink {
                        MullvadCountriesView(nodes: mullvad, current: current) { pick($0) }
                    } label: {
                        HStack(spacing: 10) {
                            Image(systemName: "globe.europe.africa").frame(width: 24).foregroundStyle(Brand.green)
                            VStack(alignment: .leading, spacing: 2) {
                                Text("Mullvad").foregroundStyle(.primary)
                                Text(verbatim: mullvadSubtitle(mullvad)).font(.caption).foregroundStyle(.secondary).lineLimit(1)
                            }
                        }
                    }
                }
            }
            if !own.isEmpty {
                Section("Your exit nodes") { ForEach(own) { row($0) } }
            }
            if searching {
                let found = filtered.filter(\.mullvad)
                if !found.isEmpty { Section("Mullvad") { ForEach(found) { row($0) } } }
            }
            if model.exitNodes.isEmpty && model.tailnetJoined != nil && !loading {
                Section {
                    Text("No device in your tailnet offers itself as an exit node. Set one up on that device (and approve it in the admin console), or add Mullvad to your tailnet.")
                        .font(.footnote).foregroundStyle(.secondary)
                }
            }
            if !current.isEmpty {
                Section {
                    Button("Remove the exit node", role: .destructive) { model.setExitHop(nil); dismiss() }
                }
            }
        }
        .overlay { if loading && model.exitNodes.isEmpty { ProgressView() } }
        .searchable(text: $search, prompt: "Device or place")
        .navigationTitle("Exit node")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
        }
        .refreshable { await model.loadExitNodes() }
        .task {
            loading = true
            await model.loadExitNodes()
            loading = false
        }
    }

    private func pick(_ n: TailnetExitNode) {
        UISelectionFeedbackGenerator().selectionChanged()
        model.setExitHop(n)
        dismiss()
    }

    private func mullvadSubtitle(_ nodes: [TailnetExitNode]) -> String {
        if let c = nodes.first(where: { $0.id == current }) {
            return [c.city, c.country].filter { !$0.isEmpty }.joined(separator: ", ") + " · in use"
        }
        let countries = Set(nodes.map(\.country)).count
        return "\(countries) countries, \(nodes.count) exit nodes"
    }

    private func row(_ n: TailnetExitNode) -> some View {
        Button {
            pick(n)
        } label: {
            HStack(spacing: 10) {
                Image(systemName: n.mullvad ? "globe.europe.africa" : "desktopcomputer")
                    .frame(width: 24).foregroundStyle(n.online ? Brand.green : Color.secondary)
                VStack(alignment: .leading, spacing: 2) {
                    Text(n.mullvad ? (n.city.isEmpty ? n.name : n.city) : n.label).foregroundStyle(.primary)
                    Text(verbatim: subtitle(n)).font(.caption).foregroundStyle(.secondary).lineLimit(1)
                }
                Spacer()
                if n.id == current { Image(systemName: "checkmark").foregroundStyle(Brand.green) }
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .disabled(!n.online && n.id != current)
    }

    private func subtitle(_ n: TailnetExitNode) -> String {
        let state = n.online ? "online" : "offline"
        if n.mullvad { return n.name + " · " + state }
        return [n.os, state].filter { !$0.isEmpty }.joined(separator: " · ")
    }
}


/// Mullvad's exit nodes by country (Tailscale's app does the same); a country opens its cities.
struct MullvadCountriesView: View {
    let nodes: [TailnetExitNode]
    let current: String
    let pick: (TailnetExitNode) -> Void

    var body: some View {
        List {
            ForEach(ExitGroup.countries(nodes)) { country in
                NavigationLink {
                    MullvadCountryView(country: country, current: current, pick: pick)
                } label: {
                    HStack(spacing: 10) {
                        Text(ExitGroup.flag(country.code)).frame(width: 24)
                        VStack(alignment: .leading, spacing: 2) {
                            Text(country.name)
                            Text(verbatim: summary(country)).font(.caption).foregroundStyle(.secondary)
                        }
                        Spacer()
                        if country.nodes.contains(where: { $0.id == current }) {
                            Image(systemName: "checkmark").foregroundStyle(Brand.green)
                        }
                    }
                }
                .disabled(!country.nodes.contains(where: \.online))
            }
        }
        .navigationTitle("Mullvad")
        .navigationBarTitleDisplayMode(.inline)
    }

    private func summary(_ c: ExitGroup) -> String {
        let cities = Set(c.nodes.map(\.city)).count
        let online = c.nodes.filter(\.online).count
        return (cities == 1 ? "1 city" : "\(cities) cities") + " · " + (online == 0 ? "offline" : "\(online) online")
    }
}

/// One country: its best node, then each city (a city picks its best node).
struct MullvadCountryView: View {
    let country: ExitGroup
    let current: String
    let pick: (TailnetExitNode) -> Void

    var body: some View {
        List {
            if let best = country.best, best.online {
                Section {
                    place("Best in \(country.name)", detail: best.city.isEmpty ? best.name : "\(best.city) · \(best.name)", node: best,
                          selected: false)
                } footer: {
                    Text("The node Mullvad ranks first in this country right now. ResProxy keeps using that node until you pick another.")
                }
            }
            Section("Cities") {
                ForEach(ExitGroup.cities(country.nodes)) { city in
                    if let best = city.best {
                        place(city.name, detail: city.nodes.count == 1 ? best.name : "\(city.nodes.count) nodes · \(best.name)",
                              node: best, selected: city.nodes.contains { $0.id == current })
                    }
                }
            }
        }
        .navigationTitle("\(ExitGroup.flag(country.code)) \(country.name)")
        .navigationBarTitleDisplayMode(.inline)
    }

    private func place(_ title: String, detail: String, node: TailnetExitNode, selected: Bool) -> some View {
        Button { pick(node) } label: {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text(title).foregroundStyle(.primary)
                    Text(verbatim: node.online ? detail : detail + " · offline").font(.caption).foregroundStyle(.secondary).lineLimit(1)
                }
                Spacer()
                if selected { Image(systemName: "checkmark").foregroundStyle(Brand.green) }
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .disabled(!node.online)
    }
}
