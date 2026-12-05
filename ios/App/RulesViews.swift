// Settings → Site rules (shared/FORMAT.md → Rules): sites (domains, IPs, CIDRs) that go direct, are blocked or use
// another saved chain. First match wins. The tunnel builds the other chains next to the active one, each with its own
// IP check; their status comes with the tunnel's.

import ResProxyCore
import SwiftUI

func ruleTargetLabel(_ s: AppSettings, _ target: String) -> String {
    switch target {
    case Rule.DIRECT: return "Direct (no chain)"
    case Rule.BLOCK: return "Blocked"
    default:
        guard let c = s.chains.first(where: { $0.id == target }) else { return "Deleted chain (rule skipped)" }
        return (c.name.isEmpty ? "Unnamed chain" : c.name) + (c.id == s.activeChain ? " (active)" : "")
    }
}

struct RulesView: View {
    @EnvironmentObject var model: AppModel
    @State private var editing: Rule?

    private var s: AppSettings { model.settings }

    var body: some View {
        List {
            if let rcs = model.status.ruleChains, model.isActive, !rcs.isEmpty {
                Section("Chains in use by rules") {
                    ForEach(rcs) { rc in
                        VStack(alignment: .leading, spacing: 2) {
                            HStack {
                                Circle().fill(rc.open ? Brand.connected : Brand.down).frame(width: 8, height: 8)
                                Text(rc.name).font(.subheadline.weight(.medium))
                                Spacer()
                                if let ip = rc.exitIp { Text(verbatim: ip).font(.caption.monospaced()).foregroundStyle(.secondary) }
                            }
                            if let m = rc.message { Text(m).font(.caption).foregroundStyle(rc.open ? Color.secondary : Brand.down) }
                        }
                    }
                }
            }
            Section {
                ForEach(s.rules) { r in
                    Button { editing = r } label: {
                        HStack {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(r.name.isEmpty ? (r.match.first ?? "New rule") : r.name)
                                    .foregroundStyle(r.enabled ? Color.primary : Color.secondary)
                                Text(verbatim: r.match.prefix(3).joined(separator: ", ") + (r.match.count > 3 ? " +\(r.match.count - 3)" : ""))
                                    .font(.caption).foregroundStyle(.secondary).lineLimit(1)
                                Text("→ " + ruleTargetLabel(s, r.target)).font(.caption)
                                    .foregroundStyle(r.target == Rule.BLOCK ? Brand.down : Color.accentColor)
                            }
                            Spacer()
                            Toggle("", isOn: Binding(get: { r.enabled }, set: { on in
                                model.updateSettings { st in if let i = st.rules.firstIndex(where: { $0.id == r.id }) { st.rules[i].enabled = on } }
                            })).labelsHidden()
                        }
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                }
                .onDelete { idx in model.updateSettings { $0.rules.remove(atOffsets: idx) } }
                .onMove { from, to in model.updateSettings { $0.rules.move(fromOffsets: from, toOffset: to) } }
                Button { editing = Rule(name: "", match: [], target: Rule.DIRECT) } label: { Label("Add a rule", systemImage: "plus.circle") }
            } header: { Text("Rules (first match wins)") } footer: {
                Text("Everything else uses the active chain. A site's subdomains are included. IP and CIDR rules match only apps that connect to an address directly. A chain used by a rule runs next to the active one with its own IP check; only one VPN and one tailnet exit node can be in use at a time.")
            }
        }
        .navigationTitle("Site rules")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar { if !s.rules.isEmpty { EditButton() } }
        .sheet(item: $editing) { r in NavigationStack { RuleEditor(rule: r) } }
    }
}

struct RuleEditor: View {
    @EnvironmentObject var model: AppModel
    @Environment(\.dismiss) private var dismiss
    let rule: Rule
    @State private var name = ""
    @State private var matchText = ""
    @State private var target = Rule.DIRECT
    @State private var loaded = false

    private var isNew: Bool { !model.settings.rules.contains { $0.id == rule.id } }
    private var entries: [String] {
        matchText.split(whereSeparator: { $0 == "\n" || $0 == "," || $0 == " " })
            .map { Self.clean(String($0)) }.filter { !$0.isEmpty }
    }

    /// Pasted URLs become their host; "*.example.com" means example.com (subdomains are always included).
    static func clean(_ raw: String) -> String {
        var t = raw.trimmingCharacters(in: .whitespaces).lowercased()
        if let u = URL(string: t), let h = u.host, t.contains("://") { t = h }
        if t.hasPrefix("*.") { t.removeFirst(2) }
        if t.hasSuffix(".") { t.removeLast() }
        return t
    }

    var body: some View {
        Form {
            Section { TextField("Name (optional)", text: $name) }
            Section {
                TextEditor(text: $matchText)
                    .frame(minHeight: 110)
                    .font(.body.monospaced())
                    .textInputAutocapitalization(.never).autocorrectionDisabled().keyboardType(.URL)
            } header: { Text("Sites") } footer: {
                Text("One per line: a domain (example.com covers its subdomains), an IP or a CIDR like 10.0.0.0/8.")
            }
            Section("Send them") {
                Picker("Send them", selection: $target) {
                    Text("Direct (no chain)").tag(Rule.DIRECT)
                    Text("Blocked").tag(Rule.BLOCK)
                    ForEach(model.settings.chains) { c in
                        Text(ruleTargetLabel(model.settings, c.id)).tag(c.id)
                    }
                }
                .pickerStyle(.inline).labelsHidden()
            }
            if target == Rule.DIRECT {
                Section { Text("Direct traffic shows your own IP to these sites.").font(.footnote).foregroundStyle(.secondary) }
            }
            if !isNew {
                Section {
                    Button("Delete rule", role: .destructive) {
                        model.updateSettings { $0.rules.removeAll { $0.id == rule.id } }
                        dismiss()
                    }
                }
            }
        }
        .navigationTitle(isNew ? "New rule" : "Rule")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
            ToolbarItem(placement: .confirmationAction) {
                Button("Save") { save(); dismiss() }.disabled(entries.isEmpty)
            }
        }
        .onAppear {
            guard !loaded else { return }
            loaded = true
            name = rule.name; matchText = rule.match.joined(separator: "\n"); target = rule.target
        }
    }

    private func save() {
        var r = rule
        r.name = name.trimmingCharacters(in: .whitespaces)
        r.match = Array(NSOrderedSet(array: entries)) as? [String] ?? entries
        r.target = target
        model.updateSettings { s in
            if let i = s.rules.firstIndex(where: { $0.id == r.id }) { s.rules[i] = r } else { s.rules.append(r) }
        }
    }
}
