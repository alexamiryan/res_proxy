// Config push screens: the "Accept configs" switch (Backup & transfer, first run), the receiver's code dialog and
// preview (global, for both transports), and Settings → Backup & transfer → Push to other devices.

import CoreImage.CIFilterBuiltins
import ResProxyCore
import SwiftUI

/// "Accept configs" with what it does and how long it stays on.
struct AcceptConfigsRow: View {
    @EnvironmentObject var model: AppModel
    @State private var showQr = false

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
                if let b = model.bleNote { Text(b).font(.footnote).foregroundStyle(.secondary) }
                if model.pushQr != nil {
                    // Borderless: in a Form row next to the toggle, a plain button doesn't get its own taps.
                    Button { model.updatePushQr(); showQr = true } label: { Label("Show QR code", systemImage: "qrcode") }
                        .font(.subheadline).buttonStyle(.borderless)
                }
            }
            if let n = model.pushNote { Text(n).font(.footnote).foregroundStyle(Color.accentColor) }
        }
        .sheet(isPresented: $showQr) { PushQrSheet().environmentObject(model).tint(Brand.green) }
    }

    private var where_: String {
        let tailnet = model.tailnet.running && model.tailnet.status?.running == true
        let ble = model.bleReceiver.advertising ? ", nearby over Bluetooth" : ""
        return (tailnet ? "Listening on this network\(ble) and the tailnet. " : "Listening on this network\(ble) (the tailnet isn't running). ")
            + "Keep ResProxy open: Wi-Fi and Bluetooth only work while it's on screen. On the other device: Settings → Backup & transfer → Push to other devices, or scan this device's QR code."
    }
}

/// The pairing QR code (shared/FORMAT.md → QR pairing): the other device scans it and pushes without a code.
struct PushQrSheet: View {
    @EnvironmentObject var model: AppModel
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            VStack(spacing: 16) {
                if let q = model.pushQr, let img = Self.image(q.link) {
                    Image(uiImage: img).interpolation(.none).resizable().scaledToFit()
                        .frame(maxWidth: 300).padding(8).background(Color.white).clipShape(RoundedRectangle(cornerRadius: 12))
                    Text("Android: scan it with the camera app. iPhone: ResProxy → Settings → Backup & transfer → Push to other devices → Scan QR code. No code to type: scanning it is enough.")
                        .font(.footnote).multilineTextAlignment(.center)
                    Text(verbatim: [q.addrs.isEmpty ? nil : "Wi-Fi: " + q.addrs.joined(separator: ", "), q.ble ? "Bluetooth" : nil]
                        .compactMap { $0 }.joined(separator: " · ").ifEmpty("No Wi-Fi address or Bluetooth here: connect to Wi-Fi or turn Bluetooth on."))
                        .font(.caption).foregroundStyle(.secondary).multilineTextAlignment(.center)
                } else {
                    Text("Turn on Accept configs to show a QR code.").foregroundStyle(.secondary)
                }
            }
            .padding(24)
            .navigationTitle("Push here")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { ToolbarItem(placement: .confirmationAction) { Button("Done") { dismiss() } } }
        }
        .presentationDetents([.large])
    }

    static func image(_ s: String) -> UIImage? {
        let f = CIFilter.qrCodeGenerator()
        f.message = Data(s.utf8)
        f.correctionLevel = "L"
        guard let out = f.outputImage else { return nil }
        let scaled = out.transformed(by: CGAffineTransform(scaleX: 8, y: 8))
        guard let cg = CIContext().createCGImage(scaled, from: scaled.extent) else { return nil }
        return UIImage(cgImage: cg)
    }
}

private extension String {
    func ifEmpty(_ s: String) -> String { isEmpty ? s : self }
}

// MARK: - receiving

/// The code to type on the sender (LAN), shown while the session waits for the data.
struct LanCodeSheet: View {
    @EnvironmentObject var model: AppModel
    let prompt: LanCodePrompt

    @State private var typed = ""

    var body: some View {
        if prompt.confirm { confirmStage } else { codeStage }
    }

    /// Step 2: the data arrived; the user types the code the sending device shows now. A device that isn't the one the
    /// user is holding can't show it, so nothing it sent is delivered.
    private var confirmStage: some View {
        VStack(spacing: 16) {
            Image(systemName: "checkmark.shield").font(.system(size: 40)).foregroundStyle(Brand.green)
            Text("Enter the code shown on \(prompt.sender)").font(.headline).multilineTextAlignment(.center)
            Text(verbatim: prompt.via == "Bluetooth" ? "Over Bluetooth" : "Over Wi-Fi" + (prompt.peer.isEmpty ? "" : " from \(prompt.peer)"))
                .font(.footnote).foregroundStyle(.secondary)
            TextField("123 456", text: $typed)
                .keyboardType(.numberPad).font(.title2.monospacedDigit()).multilineTextAlignment(.center)
                .textFieldStyle(.roundedBorder).frame(maxWidth: 200)
                .onChange(of: typed) { t in
                    let d = String(t.filter(\.isNumber).prefix(6))
                    if d != t { typed = d }
                }
            if prompt.wrong {
                Text("That's not it. \(prompt.triesLeft) \(prompt.triesLeft == 1 ? "try" : "tries") left.").font(.footnote).foregroundStyle(Brand.down)
            } else {
                Text("No code on the device you're pushing from? Cancel: then another device sent this.")
                    .font(.footnote).foregroundStyle(.secondary).multilineTextAlignment(.center)
            }
            HStack {
                Button("Cancel", role: .cancel) { model.cancelLanSession() }.buttonStyle(.bordered)
                Button("Continue") { model.submitPushConfirm(typed); typed = "" }
                    .buttonStyle(.borderedProminent).disabled(typed.count != 6)
            }
        }
        .padding(24)
        .presentationDetents([.medium])
        .interactiveDismissDisabled()
    }

    private var codeStage: some View {
        VStack(spacing: 18) {
            Image(systemName: "lock.shield").font(.system(size: 44)).foregroundStyle(Brand.green)
            Text("\(prompt.sender) wants to push settings\(prompt.via == "Bluetooth" ? " over Bluetooth" : "")").font(.headline).multilineTextAlignment(.center)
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
                    // LAN / Bluetooth: the name is whatever the sender typed; only the tailnet's comes from the node.
                    LabeledContent(push.via == .tailnet ? "From" : "From (not verified)", value: push.from)
                    LabeledContent("Via", value: push.via == .lan ? "Local network" : push.via == .bluetooth ? "Bluetooth" : "Tailnet")
                    if !push.peer.isEmpty {
                        LabeledContent("Address") { Text(verbatim: push.peer) }
                    }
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
                    Section("Check before applying") {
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
    @StateObject private var ble = BlePushBrowser()
    @StateObject private var lan = LanPushSend()
    @State private var scanning = false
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
    /// A link from outside the app (camera, another app): asked before anything is sent to it.
    @State private var confirmQr: PushQrLink?

    private var destinations: [PushDestination] {
        let tsNames = Set(tailnetTargets.flatMap { [$0.name.lowercased(), $0.device.lowercased()] }.filter { !$0.isEmpty })
        let own = model.lanReceiver.ownServiceName
        let ts = tailnetTargets.map { PushDestination(kind: .tailnet($0)) }
        // A device on several: the tailnet one (no code needed), then Wi-Fi, then Bluetooth.
        let lanList = browser.targets.filter { $0.name != own && !tsNames.contains($0.name.lowercased()) }.map { PushDestination(kind: .lan($0)) }
        let seen = tsNames.union(lanList.map { $0.name.lowercased() })
        let bleList = ble.targets.filter { !seen.contains($0.name.lowercased()) }.map { PushDestination(kind: .ble($0)) }
        return ts + lanList + bleList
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
            if let q = model.pushLink {
                Section {
                    Button { if model.pushLinkExternal { confirmQr = q } else { sendQr(q) } } label: {
                        HStack {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(q.name.isEmpty ? "Scanned device" : q.name).foregroundColor(Color(.label))
                                Text(verbatim: "QR code" + PushDestination.platform(q.platform) + " · " + Self.reach(q)).font(.footnote).foregroundColor(Color(.secondaryLabel))
                            }
                            Spacer()
                            if sendingTo == "qr" { ProgressView() } else { Image(systemName: "paperplane").foregroundStyle(Color.accentColor) }
                        }
                    }
                    .disabled(sendingTo != nil || (!everything && parts.isEmpty))
                } header: { Text(model.pushLinkExternal ? "From a link" : "From the QR code") } footer: {
                    if model.pushLinkExternal {
                        Text("This came from a link opened outside ResProxy. Choose what to send; you'll be asked before anything goes.")
                    } else {
                        Text("A QR code works while Accept configs stays on there: turning it off and on shows a new one.")
                    }
                }
            }
            Section {
                Button { scanning = true } label: { Label("Scan QR code", systemImage: "qrcode.viewfinder") }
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
                    Text("Devices show up while “Accept configs” is on there (Settings → Backup & transfer), on this Wi-Fi, nearby over Bluetooth or on your tailnet. Not showing up? Show its QR code there and scan it.")
                    if let e = browser.error { Text(e).foregroundStyle(Brand.down) }
                    if let b = ble.problem, b != "Bluetooth is starting" { Text(b) }
                    if let n = tailnetNote { Text(n) }
                }
            }
            if let r = result {
                Section { Label(r, systemImage: resultOk ? "checkmark.circle.fill" : "exclamationmark.triangle.fill")
                    .foregroundStyle(resultOk ? Brand.connected : Brand.down) }
            }
        }
        .navigationTitle("Push to other devices")
        .onAppear {
            browser.start(); if !model.demo { ble.start() }
            // A link from outside: nothing preselected, so nothing goes by a single tap.
            if model.pushLink != nil && model.pushLinkExternal { everything = false; parts = [] }
        }
        .onDisappear {
            browser.stop(); ble.stop(); lan.cancel()
            // Leaving the page forgets the link (it isn't offered again later).
            model.pushLink = nil; model.pushLinkExternal = false
        }
        .alert("Send settings?", isPresented: Binding(get: { confirmQr != nil }, set: { if !$0 { confirmQr = nil } }), presenting: confirmQr) { q in
            Button("Send") { sendQr(q) }
            Button("Cancel", role: .cancel) {}
        } message: { q in
            Text(verbatim: "Send \(partsText) to \(q.name.isEmpty ? "an unnamed device" : q.name) at \(Self.reach(q))? Only if you scanned this code on your own device's screen.")
        }
        .sheet(isPresented: $scanning) {
            QRScanSheet { text in
                scanning = false
                if let q = PushQrLink(link: text) { model.pushLink = q; model.pushLinkExternal = false } else {
                    resultOk = false; result = "That QR code isn't a ResProxy push code. On the other device: Accept configs → Show QR code."
                }
            }
        }
        .task { await pollTailnet() }
        .onChange(of: lan.phase) { ph in lanPhase(ph) }
        .onChange(of: model.pushLink) { q in
            // A new link from outside while the page is open: unselect again.
            if q != nil && model.pushLinkExternal { everything = false; parts = [] }
        }
        .sheet(isPresented: $showCode, onDismiss: {
            if lan.phase == .needCode { lan.cancel(); sendingTo = nil }
            if case .confirming = lan.phase { lan.cancel(); sendingTo = nil }
        }) { codeSheet }
    }

    private func toggle(_ p: PushPart) { if parts.contains(p) { parts.remove(p) } else { parts.insert(p) } }

    /// "Everything" or the chosen parts' names, for the confirmation.
    private var partsText: String {
        everything ? "everything (replaces all settings there)" : PushPart.allCases.filter(parts.contains).map(\.label).joined(separator: ", ")
    }

    /// Where a link's session would go: its LAN addresses and / or Bluetooth.
    static func reach(_ q: PushQrLink) -> String {
        var r = q.addrs.joined(separator: ", ")
        if q.ble { r += r.isEmpty ? "Bluetooth" : " or Bluetooth" }
        return r.isEmpty ? "no address" : r
    }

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
            lan.start(.lan(t), payload: data, from: model.deviceName, ble: ble)
        case .ble(let t):
            lan.start(.ble(t), payload: data, from: model.deviceName, ble: ble)
        }
    }

    private func sendQr(_ q: PushQrLink) {
        result = nil
        let data: Data
        do { data = try model.makePush(parts: parts, full: everything) } catch {
            result = error.localizedDescription; resultOk = false; return
        }
        sendingTo = "qr"
        // A link from outside is used for one send at most.
        if model.pushLinkExternal { model.pushLink = nil; model.pushLinkExternal = false }
        if model.demo {
            Task { try? await Task.sleep(nanoseconds: 800_000_000); sendingTo = nil; resultOk = true; result = "Sent — confirm on \(q.name)" }
            return
        }
        lan.start(.qr(q), payload: data, from: model.deviceName, ble: ble)
    }

    private func lanPhase(_ ph: LanPushSend.Phase) {
        let name = lan.targetName.isEmpty ? "the other device" : lan.targetName
        switch ph {
        case .needCode: codeText = ""; showCode = true
        case .confirming: codeText = ""; showCode = true
        case .sent: showCode = false; sendingTo = nil; resultOk = true; result = "Sent — confirm on \(name)"
        case .failed(let why): showCode = false; sendingTo = nil; resultOk = false; result = "Not sent to \(name): \(why)"
        case .idle: sendingTo = nil
        default: break
        }
    }

    @ViewBuilder private var codeSheet: some View {
        if case .confirming(let cc) = lan.phase { confirmSheet(cc) } else { enterSheet }
    }

    /// The data went out; the receiver's user types this code there before anything is delivered.
    private func confirmSheet(_ code: String) -> some View {
        VStack(spacing: 18) {
            Image(systemName: "checkmark.shield").font(.system(size: 44)).foregroundStyle(Brand.green)
            Text("Enter this code on \(lan.targetName.isEmpty ? "the other device" : lan.targetName)").font(.headline).multilineTextAlignment(.center)
            Text(verbatim: String(code.prefix(3)) + " " + String(code.suffix(3)))
                .font(.system(size: 44, weight: .semibold, design: .monospaced)).textSelection(.enabled)
            Text("It proves the settings came from this device. Nothing changes there until it matches and you apply it there.")
                .font(.footnote).foregroundStyle(.secondary).multilineTextAlignment(.center)
            Button("Cancel", role: .cancel) { lan.cancel(); showCode = false }.buttonStyle(.bordered)
        }
        .padding(24)
        .presentationDetents([.medium])
    }

    private var enterSheet: some View {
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
                    Text("Type the 6-digit code shown on \(lan.targetName.isEmpty ? "the other device" : lan.targetName). Nothing is sent until it matches.")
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
