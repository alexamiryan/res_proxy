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
            if !model.settings.tailnet.enabled {
                Section {
                    Text("Exit nodes are devices of your tailnet. Turn on the tailnet first (Settings → Tailnet).")
                        .foregroundStyle(.secondary)
                }
            } else if let note = model.exitNodesNote {
                Section { Text(note).font(.footnote).foregroundStyle(.secondary) }
            }
            let own = filtered.filter { !$0.mullvad }
            let mullvad = filtered.filter(\.mullvad)
            if !own.isEmpty {
                Section("Your devices") { ForEach(own) { row($0) } }
            }
            if !mullvad.isEmpty {
                // Mullvad's exit nodes come with the tailnet's Mullvad add-on: grouped by country.
                ForEach(Dictionary(grouping: mullvad, by: \.country).sorted { $0.key < $1.key }, id: \.key) { country, nodes in
                    Section("Mullvad · " + (country.isEmpty ? "Other" : country)) { ForEach(nodes) { row($0) } }
                }
            }
            if model.exitNodes.isEmpty && model.settings.tailnet.enabled && !loading {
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

    private func row(_ n: TailnetExitNode) -> some View {
        Button {
            UISelectionFeedbackGenerator().selectionChanged()
            model.setExitHop(n)
            dismiss()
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
