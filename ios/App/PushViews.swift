// Config push screens: the "Accept configs" switch (Backup & transfer, first run), the receiver's code dialog and
// preview (global, for both transports), and Settings → Backup & transfer → Push to other devices.

import ResProxyCore
import SwiftUI

/// "Accept configs" with what it does and how long it stays on.
struct AcceptConfigsRow: View {
    @EnvironmentObject var model: AppModel

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Toggle(isOn: Binding(get: { model.accepting }, set: { model.setAccepting($0) })) {
                SettingLabel(title: "Accept configs", subtitle: model.accepting ? nil : "Let another device of yours send its settings here. Turns itself off after 10 minutes.")
            }
            if let until = model.acceptUntil, model.accepting {
                TimelineView(.periodic(from: .now, by: 1)) { ctx in
                    let left = max(0, Int((Double(until) / 1000 - ctx.date.timeIntervalSince1970).rounded(.up)))
                    Text(verbatim: "Off in \(left / 60):\(String(format: "%02d", left % 60)) (at \(Date(timeIntervalSince1970: Double(until) / 1000).formatted(date: .omitted, time: .shortened)))")
                        .font(.footnote.monospacedDigit()).foregroundStyle(Color.accentColor)
                }
                Text(where_).font(.footnote).foregroundStyle(.secondary)
                if let e = model.lanError { Text(e).font(.footnote).foregroundStyle(Brand.down) }
            }
            if let n = model.pushNote { Text(n).font(.footnote).foregroundStyle(Color.accentColor) }
        }
    }

    private var where_: String {
        let tailnet = model.tailnet.running && model.tailnet.status?.running == true
        return (tailnet ? "Listening on this network and the tailnet. " : "Listening on this network (the tailnet isn't running). ")
            + "Keep ResProxy open: the local network only works while it's on screen. On the other device: Settings → Backup & transfer → Push to other devices."
    }
}

// MARK: - receiving

/// The code to type on the sender (LAN), shown while the session waits for the data.
struct LanCodeSheet: View {
    @EnvironmentObject var model: AppModel
    let prompt: LanCodePrompt

    var body: some View {
        VStack(spacing: 18) {
            Image(systemName: "lock.shield").font(.system(size: 44)).foregroundStyle(Brand.green)
            Text("\(prompt.sender) wants to push settings").font(.headline).multilineTextAlignment(.center)
            Text("Enter this code there:").font(.subheadline).foregroundStyle(.secondary)
            Text(verbatim: String(prompt.code.prefix(3)) + " " + String(prompt.code.suffix(3)))
                .font(.system(size: 44, weight: .semibold, design: .monospaced)).textSelection(.enabled)
            Text("Nothing is sent until the code matches. You'll see what's in it before anything changes here.")
                .font(.footnote).foregroundStyle(.secondary).multilineTextAlignment(.center)
            Button("Cancel", role: .cancel) { model.cancelLanSession() }.buttonStyle(.bordered)
        }
        .padding(24)
        .presentationDetents([.medium])
        .interactiveDismissDisabled()
    }
}

/// What a push would change; Apply or Discard.
struct PushPreviewSheet: View {
    @EnvironmentObject var model: AppModel
    let push: IncomingPush
    @State private var confirmFull = false
    @State private var busy = false

    var body: some View {
        let p = push.payload
        let warnings = Push.warnings(p, into: model.pushState)
        NavigationStack {
            Form {
                Section {
                    LabeledContent("From", value: push.from)
                    LabeledContent("Via", value: push.via == .lan ? "Local network" : "Tailnet")
                    if push.own == false {
                        Label("Not one of your devices: it's shared into your tailnet or tagged. Apply only if you expected it.",
                              systemImage: "exclamationmark.triangle.fill")
                            .font(.footnote).foregroundStyle(Brand.pending)
                    }
                    if p.full {
                        Label("Everything: replaces everything here and disconnects", systemImage: "arrow.triangle.2.circlepath")
                            .font(.subheadline.weight(.medium)).foregroundStyle(Brand.down)
                    }
                }
                Section {
                    ForEach(p.parts) { part in
                        VStack(alignment: .leading, spacing: 2) {
                            Text(part.label)
                            Text(Push.summary(part, p.backup, tailnetAuthKey: p.tailnetAuthKey)).font(.footnote).foregroundStyle(.secondary)
                        }
                    }
                } header: { Text(p.full ? "Contains" : "Replaces or adds") } footer: {
                    if !p.full { Text("Everything else here stays as it is. Connected stays connected.") }
                }
                let shown = warnings.filter { !$0.hasPrefix("Replaces everything") }
                if !shown.isEmpty {
                    Section("Check after applying") {
                        ForEach(shown, id: \.self) { w in
                            Label(w, systemImage: "exclamationmark.circle").font(.footnote).foregroundStyle(Brand.pending)
                        }
                    }
                }
                Section {
                    Button {
                        if p.full { confirmFull = true } else { apply() }
                    } label: { Text(busy ? "Applying…" : "Apply").frame(maxWidth: .infinity) }
                        .buttonStyle(.borderedProminent).controlSize(.large).disabled(busy)
                    Button("Discard", role: .destructive) { model.discardPush(push) }.frame(maxWidth: .infinity)
                }
                .listRowBackground(Color.clear)
            }
            .navigationTitle("Settings received")
            .navigationBarTitleDisplayMode(.inline)
            .alert("Replace everything here?", isPresented: $confirmFull) {
                Button("Replace", role: .destructive) { apply() }
                Button("Cancel", role: .cancel) {}
            } message: { Text("All accounts and settings here are replaced and ResProxy disconnects.") }
        }
        .interactiveDismissDisabled()
    }

    private func apply() {
        busy = true
        Task { await model.applyPush(push); busy = false }
    }
}

// MARK: - sending

struct PushView: View {
    @EnvironmentObject var model: AppModel
    @StateObject private var browser = LanPushBrowser()
    @StateObject private var lan = LanPushSend()
    @State private var everything = true
    @State private var parts: Set<PushPart> = [.CHAINS, .RULES, .DNS]
    @State private var tailnetTargets: [PushTarget] = []
    @State private var tailnetNote: String?
    @State private var searching = false
    @State private var sendingTo: String?
    @State private var result: String?
    @State private var resultOk = false
    @State private var codeText = ""
    @State private var showCode = false

    private var destinations: [PushDestination] {
        let tsNames = Set(tailnetTargets.flatMap { [$0.name.lowercased(), $0.device.lowercased()] }.filter { !$0.isEmpty })
        let own = model.lanReceiver.ownServiceName
        let ts = tailnetTargets.map { PushDestination(kind: .tailnet($0)) }
        // A device on both: the tailnet one (no code needed).
        let lanList = browser.targets.filter { $0.name != own && !tsNames.contains($0.name.lowercased()) }.map { PushDestination(kind: .lan($0)) }
        return ts + lanList
    }

    var body: some View {
        let (own, key) = model.ownPushBackup()
        Form {
            Section {
                Picker("What to send", selection: $everything) {
                    Text("Everything").tag(true)
                    Text("Choose").tag(false)
                }
                .pickerStyle(.segmented)
                if everything {
                    Text("Replaces everything on the other device, which disconnects. Its Mullvad device and tailnet name stay its own.")
                        .font(.footnote).foregroundStyle(.secondary)
                } else {
                    ForEach(PushPart.allCases) { p in
                        Button { toggle(p) } label: {
                            HStack(spacing: 12) {
                                Image(systemName: parts.contains(p) ? "checkmark.circle.fill" : "circle")
                                    .font(.title3).foregroundStyle(parts.contains(p) ? Brand.green : Color.secondary)
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(p.label).foregroundColor(Color(.label))
                                    Text(Push.summary(p, own, tailnetAuthKey: key)).font(.footnote).foregroundColor(Color(.secondaryLabel))
                                }
                            }
                        }
                    }
                }
            } footer: {
                if !everything { Text("Only the chosen parts change there; the rest stays. Passwords and keys travel only with their part.") }
            }
            Section {
                if destinations.isEmpty {
                    HStack(spacing: 10) {
                        ProgressView()
                        Text("Looking for devices…").foregroundStyle(.secondary)
                    }
                }
                ForEach(destinations) { d in
                    Button { send(d) } label: {
                        HStack {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(d.name).foregroundColor(Color(.label))
                                Text(d.detail).font(.footnote).foregroundColor(Color(.secondaryLabel))
                            }
                            Spacer()
                            if sendingTo == d.id { ProgressView() } else {
                                Image(systemName: "paperplane").foregroundStyle(Color.accentColor)
                            }
                        }
                    }
                    .disabled(sendingTo != nil || (!everything && parts.isEmpty))
                }
            } header: {
                HStack { Text("Send to"); Spacer(); if searching { ProgressView().controlSize(.mini) } }
            } footer: {
                VStack(alignment: .leading, spacing: 4) {
                    Text("Devices show up while “Accept configs” is on there (Settings → Backup & transfer), on this Wi-Fi or your tailnet.")
                    if let e = browser.error { Text(e).foregroundStyle(Brand.down) }
                    if let n = tailnetNote { Text(n) }
                }
            }
            if let r = result {
                Section { Label(r, systemImage: resultOk ? "checkmark.circle.fill" : "exclamationmark.triangle.fill")
                    .foregroundStyle(resultOk ? Brand.connected : Brand.down) }
            }
        }
        .navigationTitle("Push to other devices")
        .onAppear { browser.start() }
        .onDisappear { browser.stop(); lan.cancel() }
        .task { await pollTailnet() }
        .onChange(of: lan.phase) { ph in lanPhase(ph) }
        .sheet(isPresented: $showCode, onDismiss: { if lan.phase == .needCode { lan.cancel(); sendingTo = nil } }) { codeSheet }
    }

    private func toggle(_ p: PushPart) { if parts.contains(p) { parts.remove(p) } else { parts.insert(p) } }

    /// Tailnet devices with an open window, every 20 s while the page is open.
    private func pollTailnet() async {
        while !Task.isCancelled {
            if model.isActive && model.tailnet.running || model.demo {
                searching = true
                let (t, why) = await model.pushTargets()
                searching = false
                if let t { tailnetTargets = t; tailnetNote = nil } else { tailnetNote = why.map { "Tailnet: \($0)" } }
            } else {
                tailnetTargets = []
                tailnetNote = model.tailnetJoined != nil ? "Turn ResProxy on with the tailnet to reach your devices over it." : nil
            }
            try? await Task.sleep(nanoseconds: 20_000_000_000)
        }
    }

    private func send(_ d: PushDestination) {
        result = nil
        let data: Data
        do { data = try model.makePush(parts: parts, full: everything) } catch {
            result = error.localizedDescription; resultOk = false; return
        }
        sendingTo = d.id
        switch d.kind {
        case .tailnet(let t):
            Task {
                let why = await model.sendTailnetPush(to: t, data: data)
                sendingTo = nil
                resultOk = why == nil
                result = why.map { "Not sent to \(d.name): \($0)" } ?? "Sent — confirm on \(d.name)"
            }
        case .lan(let t):
            if model.demo { sendingTo = nil; codeText = ""; showCode = true; return }
            lan.start(t, payload: data, from: model.deviceName)
        }
    }

    private func lanPhase(_ ph: LanPushSend.Phase) {
        let name = lan.target?.name ?? "the other device"
        switch ph {
        case .needCode: codeText = ""; showCode = true
        case .sent: showCode = false; sendingTo = nil; resultOk = true; result = "Sent — confirm on \(name)"
        case .failed(let why): showCode = false; sendingTo = nil; resultOk = false; result = "Not sent to \(name): \(why)"
        case .idle: sendingTo = nil
        default: break
        }
    }

    private var codeSheet: some View {
        NavigationStack {
            Form {
                Section {
                    TextField("123 456", text: $codeText)
                        .keyboardType(.numberPad).font(.title2.monospacedDigit()).multilineTextAlignment(.center)
                        .onChange(of: codeText) { t in
                            let d = String(t.filter(\.isNumber).prefix(6))
                            if d != t { codeText = d }
                        }
                } footer: {
                    Text("Type the 6-digit code shown on \(lan.target?.name ?? "the other device"). Nothing is sent until it matches.")
                }
                Section {
                    Button { lan.enter(codeText) } label: {
                        Text(lan.phase == .sending ? "Sending…" : "Send").frame(maxWidth: .infinity)
                    }
                    .disabled(codeText.count != 6 || lan.phase != .needCode)
                }
            }
            .navigationTitle("Enter the code")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { ToolbarItem(placement: .cancellationAction) { Button("Cancel") { lan.cancel(); showCode = false } } }
        }
        .presentationDetents([.medium])
    }
}
