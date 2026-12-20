// Config push over Bluetooth LE (shared/FORMAT.md → Config push → Bluetooth transport): the receiver advertises a
// service whose one characteristic tells its name and L2CAP PSM; the session (the same frames as the LAN, from
// ResProxyCore) runs over an L2CAP channel without Bluetooth encryption, the frames bringing their own. iOS advertises
// only while the app is on screen. Payloads, keys and codes are never logged.

import CoreBluetooth
import Foundation
import ResProxyCore

enum PushBleIds {
    static let service = CBUUID(string: "5C2A7F30-6D1E-4B8A-9F3C-2E7D1A4B9C01")
    static let info = CBUUID(string: "5C2A7F30-6D1E-4B8A-9F3C-2E7D1A4B9C02")

    /// Why Bluetooth can't be used now, or nil.
    static func problem(_ state: CBManagerState) -> String? {
        switch state {
        case .poweredOn: return nil
        case .poweredOff: return "Bluetooth is off"
        case .unauthorized: return "Bluetooth isn't allowed: turn it on in iOS Settings → ResProxy → Bluetooth"
        case .unsupported: return "This device has no Bluetooth LE"
        default: return "Bluetooth is starting"
        }
    }
}

/// An L2CAP channel's streams as a `PushChannel`, run on their own thread's run loop.
final class StreamChannel: NSObject, PushChannel, StreamDelegate, @unchecked Sendable {
    /// Kept: the channel closes when it's released.
    private let channel: CBL2CAPChannel
    private let input: InputStream
    private let output: OutputStream
    private let lock = NSLock()
    private var inbox = Data()
    private var reader: CheckedContinuation<Data, Error>?
    private var outbox: [(Data, CheckedContinuation<Void, Error>)] = []
    private var written = 0
    private var closed: String?
    private var runLoop: CFRunLoop?
    private var thread: Thread?

    init(_ c: CBL2CAPChannel) {
        channel = c
        input = c.inputStream
        output = c.outputStream
        super.init()
        let t = Thread { [weak self] in
            guard let self else { return }
            self.lock.lock(); self.runLoop = CFRunLoopGetCurrent(); self.lock.unlock()
            for s in [self.input, self.output] as [Stream] {
                s.delegate = self
                s.schedule(in: .current, forMode: .default)
                s.open()
            }
            while self.isOpen, RunLoop.current.run(mode: .default, before: Date(timeIntervalSinceNow: 1)) {}
            for s in [self.input, self.output] as [Stream] { s.close(); s.remove(from: .current, forMode: .default) }
        }
        t.name = "dev.resproxy.push.l2cap"
        thread = t
        t.start()
    }

    private var isOpen: Bool { lock.lock(); defer { lock.unlock() }; return closed == nil }

    func start(timeout: TimeInterval) async throws {}

    func write(_ d: Data) async throws {
        try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
            lock.lock()
            if let why = closed { lock.unlock(); cont.resume(throwing: PushNetError(why)); return }
            outbox.append((d, cont))
            lock.unlock()
            perform { self.flush() }
        }
    }

    func read() async throws -> Data {
        try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Data, Error>) in
            lock.lock()
            if !inbox.isEmpty { let d = inbox; inbox = Data(); lock.unlock(); cont.resume(returning: d); return }
            if let why = closed { lock.unlock(); cont.resume(throwing: PushNetError(why)); return }
            reader = cont
            lock.unlock()
        }
    }

    func cancel() { finish("Connection closed") }

    private func perform(_ f: @escaping () -> Void) {
        lock.lock(); let rl = runLoop; lock.unlock()
        guard let rl else { DispatchQueue.global().asyncAfter(deadline: .now() + 0.05) { self.perform(f) }; return }
        CFRunLoopPerformBlock(rl, CFRunLoopMode.defaultMode.rawValue, f)
        CFRunLoopWakeUp(rl)
    }

    /// On the stream thread: writes what fits.
    private func flush() {
        while output.hasSpaceAvailable {
            lock.lock()
            guard let (d, cont) = outbox.first else { lock.unlock(); return }
            lock.unlock()
            let n = d.withUnsafeBytes { b in output.write(b.bindMemory(to: UInt8.self).baseAddress! + written, maxLength: d.count - written) }
            if n < 0 { finish(output.streamError?.localizedDescription ?? "Bluetooth connection lost"); return }
            written += n
            if written >= d.count {
                written = 0
                lock.lock(); outbox.removeFirst(); lock.unlock()
                cont.resume()
            }
            if n == 0 { return }
        }
    }

    func stream(_ s: Stream, handle e: Stream.Event) {
        switch e {
        case .hasBytesAvailable:
            var buf = [UInt8](repeating: 0, count: 16 * 1024)
            while input.hasBytesAvailable {
                let n = input.read(&buf, maxLength: buf.count)
                if n <= 0 { break }
                lock.lock()
                inbox.append(buf, count: n)
                let r = reader; reader = nil
                let d = r != nil ? inbox : Data()
                if r != nil { inbox = Data() }
                lock.unlock()
                r?.resume(returning: d)
            }
        case .hasSpaceAvailable: flush()
        case .errorOccurred: finish(s.streamError?.localizedDescription ?? "Bluetooth connection lost")
        case .endEncountered: finish("The other device closed the connection")
        default: break
        }
    }

    private func finish(_ why: String) {
        lock.lock()
        if closed != nil { lock.unlock(); return }
        closed = why
        let r = reader; reader = nil
        let pending = outbox; outbox = []
        let rl = runLoop
        lock.unlock()
        r?.resume(throwing: PushNetError(why))
        for (_, c) in pending { c.resume(throwing: PushNetError(why)) }
        if let rl { CFRunLoopWakeUp(rl) }
    }
}

/// The receiving side: publishes an L2CAP channel, the info characteristic and the advert while the window is open
/// and the app is on screen; channels go to the LAN receiver's session logic.
@MainActor
final class BlePushReceiver: NSObject, CBPeripheralManagerDelegate {
    /// A new channel for a session.
    var onChannel: ((StreamChannel) -> Void)?
    /// Why it isn't advertising (nil while it is, or before it started).
    var onState: ((String?) -> Void)?
    private var manager: CBPeripheralManager?
    private var psm: CBL2CAPPSM?
    private var name = ""
    private var id = ""
    private var channels: [StreamChannel] = []
    private(set) var advertising = false

    func start(name: String, id: String) {
        self.name = name
        self.id = id
        guard manager == nil else { return }
        // Asks for Bluetooth access the first time.
        manager = CBPeripheralManager(delegate: self, queue: .main)
    }

    func stop() {
        if let m = manager {
            m.stopAdvertising()
            m.removeAllServices()
            if let psm { m.unpublishL2CAPChannel(psm) }
        }
        manager = nil
        psm = nil
        advertising = false
        channels.removeAll()
    }

    nonisolated func peripheralManagerDidUpdateState(_ p: CBPeripheralManager) {
        MainActor.assumeIsolated {
            guard p === manager else { return }
            if let why = PushBleIds.problem(p.state) {
                advertising = false
                onState?(why)
                return
            }
            if psm == nil { p.publishL2CAPChannel(withEncryption: false) }
        }
    }

    nonisolated func peripheralManager(_ p: CBPeripheralManager, didPublishL2CAPChannel PSM: CBL2CAPPSM, error: Error?) {
        MainActor.assumeIsolated {
            guard p === manager else { return }
            if let error { onState?("Couldn't use Bluetooth: \(error.localizedDescription)"); return }
            psm = PSM
            let info: [String: Any] = ["v": 1, "name": name, "platform": "ios", "psm": Int(PSM), "i": id]
            let value = (try? JSONSerialization.data(withJSONObject: info, options: [.sortedKeys])) ?? Data()
            let c = CBMutableCharacteristic(type: PushBleIds.info, properties: [.read], value: value, permissions: [.readable])
            let svc = CBMutableService(type: PushBleIds.service, primary: true)
            svc.characteristics = [c]
            p.add(svc)
        }
    }

    nonisolated func peripheralManager(_ p: CBPeripheralManager, didAdd service: CBService, error: Error?) {
        MainActor.assumeIsolated {
            guard p === manager else { return }
            if let error { onState?("Couldn't use Bluetooth: \(error.localizedDescription)"); return }
            p.startAdvertising([CBAdvertisementDataServiceUUIDsKey: [PushBleIds.service]])
        }
    }

    nonisolated func peripheralManagerDidStartAdvertising(_ p: CBPeripheralManager, error: Error?) {
        MainActor.assumeIsolated {
            guard p === manager else { return }
            advertising = error == nil
            onState?(error.map { "Couldn't advertise over Bluetooth: \($0.localizedDescription)" })
        }
    }

    nonisolated func peripheralManager(_ p: CBPeripheralManager, didOpen channel: CBL2CAPChannel?, error: Error?) {
        MainActor.assumeIsolated {
            guard p === manager, let channel, error == nil else { return }
            let c = StreamChannel(channel)
            channels.append(c)
            if channels.count > 4 { channels.removeFirst() }
            onChannel?(c)
        }
    }
}

/// A receiver found over Bluetooth.
struct BleTarget: Identifiable, Hashable {
    var id: UUID { peripheral.identifier }
    let name: String
    let platform: String
    let psm: CBL2CAPPSM
    /// The window's id (a QR code's `bleId`).
    let windowId: String
    let peripheral: CBPeripheral
}

/// The sending side: scans for receivers while the Push page is open, reads each one's info, opens L2CAP channels.
@MainActor
final class BlePushBrowser: NSObject, ObservableObject, CBCentralManagerDelegate, CBPeripheralDelegate {
    @Published var targets: [BleTarget] = []
    /// Why Bluetooth can't be used (nil = scanning, or not started).
    @Published var problem: String?
    private var central: CBCentralManager?
    private var scanning = false
    private var asking: Set<UUID> = []
    private var known: [UUID: CBPeripheral] = [:]
    private var opening: [UUID: CheckedContinuation<StreamChannel, Error>] = [:]
    private var openPsm: [UUID: CBL2CAPPSM] = [:]

    /// Non-nil when Bluetooth can't be used now.
    var unavailable: String? { central.map { PushBleIds.problem($0.state) } ?? "Bluetooth isn't ready" }

    func start() {
        if central == nil { central = CBCentralManager(delegate: self, queue: .main) }
        scanning = true
        scan()
    }

    func stop() {
        scanning = false
        central?.stopScan()
        for p in known.values { central?.cancelPeripheralConnection(p) }
        asking.removeAll()
    }

    private func scan() {
        guard scanning, let c = central, c.state == .poweredOn, !c.isScanning else { return }
        c.scanForPeripherals(withServices: [PushBleIds.service], options: [CBCentralManagerScanOptionAllowDuplicatesKey: false])
    }

    /// The receiver advertising `id` (a QR code's), within `timeout` seconds.
    func find(id: String, timeout: TimeInterval) async -> BleTarget? {
        start()
        let end = Date().addingTimeInterval(timeout)
        while Date() < end {
            if let t = targets.first(where: { $0.windowId == id }) { return t }
            try? await Task.sleep(nanoseconds: 300_000_000)
        }
        return nil
    }

    /// Connects and opens the target's L2CAP channel.
    func open(_ t: BleTarget) async throws -> StreamChannel {
        guard let c = central, c.state == .poweredOn else { throw PushNetError(unavailable ?? "Bluetooth isn't ready") }
        central?.stopScan()
        let id = t.peripheral.identifier
        let ch: StreamChannel = try await withCheckedThrowingContinuation { cont in
            opening[id]?.resume(throwing: PushNetError("Cancelled"))
            opening[id] = cont
            openPsm[id] = t.psm
            known[id] = t.peripheral
            t.peripheral.delegate = self
            if t.peripheral.state == .connected { t.peripheral.openL2CAPChannel(t.psm) } else { c.connect(t.peripheral) }
            Task { [weak self] in
                try? await Task.sleep(nanoseconds: 15_000_000_000)
                self?.failOpen(id, "Couldn't connect over Bluetooth. Keep both devices close and try again.")
            }
        }
        return ch
    }

    private func failOpen(_ id: UUID, _ why: String) {
        guard let cont = opening.removeValue(forKey: id) else { return }
        openPsm[id] = nil
        if let p = known[id] { central?.cancelPeripheralConnection(p) }
        cont.resume(throwing: PushNetError(why))
    }

    // MARK: delegate

    nonisolated func centralManagerDidUpdateState(_ c: CBCentralManager) {
        MainActor.assumeIsolated {
            problem = PushBleIds.problem(c.state)
            if c.state == .poweredOn { scan() }
        }
    }

    nonisolated func centralManager(_ c: CBCentralManager, didDiscover p: CBPeripheral, advertisementData: [String: Any], rssi: NSNumber) {
        MainActor.assumeIsolated {
            let id = p.identifier
            guard !asking.contains(id), !targets.contains(where: { $0.peripheral.identifier == id }) else { return }
            asking.insert(id)
            known[id] = p
            p.delegate = self
            c.connect(p)
            Task { [weak self] in
                // A device that never answers can be asked again later.
                try? await Task.sleep(nanoseconds: 10_000_000_000)
                guard let self, self.asking.contains(id), self.opening[id] == nil else { return }
                self.asking.remove(id)
                self.central?.cancelPeripheralConnection(p)
            }
        }
    }

    nonisolated func centralManager(_ c: CBCentralManager, didConnect p: CBPeripheral) {
        MainActor.assumeIsolated {
            if let psm = openPsm[p.identifier] { p.openL2CAPChannel(psm) } else { p.discoverServices([PushBleIds.service]) }
        }
    }

    nonisolated func centralManager(_ c: CBCentralManager, didFailToConnect p: CBPeripheral, error: Error?) {
        MainActor.assumeIsolated {
            asking.remove(p.identifier)
            failOpen(p.identifier, "Couldn't connect over Bluetooth: \(error?.localizedDescription ?? "no answer")")
        }
    }

    nonisolated func centralManager(_ c: CBCentralManager, didDisconnectPeripheral p: CBPeripheral, error: Error?) {
        MainActor.assumeIsolated {
            asking.remove(p.identifier)
            failOpen(p.identifier, "The Bluetooth connection dropped")
        }
    }

    nonisolated func peripheral(_ p: CBPeripheral, didDiscoverServices error: Error?) {
        MainActor.assumeIsolated {
            guard let s = p.services?.first(where: { $0.uuid == PushBleIds.service }) else { done(p); return }
            p.discoverCharacteristics([PushBleIds.info], for: s)
        }
    }

    nonisolated func peripheral(_ p: CBPeripheral, didDiscoverCharacteristicsFor s: CBService, error: Error?) {
        MainActor.assumeIsolated {
            guard let ch = s.characteristics?.first(where: { $0.uuid == PushBleIds.info }) else { done(p); return }
            p.readValue(for: ch)
        }
    }

    nonisolated func peripheral(_ p: CBPeripheral, didUpdateValueFor ch: CBCharacteristic, error: Error?) {
        MainActor.assumeIsolated {
            defer { done(p) }
            guard error == nil, let v = ch.value, let o = try? JSONSerialization.jsonObject(with: v) as? [String: Any],
                  let psm = (o["psm"] as? NSNumber)?.uint16Value else { return }
            let name = String(((o["name"] as? String) ?? "").prefix(64))
            let t = BleTarget(name: name.isEmpty ? "Nearby device" : name, platform: o["platform"] as? String ?? "",
                              psm: psm, windowId: o["i"] as? String ?? "", peripheral: p)
            targets.removeAll { $0.peripheral.identifier == p.identifier || ($0.windowId == t.windowId && $0.name == t.name) }
            targets.append(t)
            targets.sort { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
        }
    }

    /// Info read (or not a receiver): disconnect until a send needs it.
    private func done(_ p: CBPeripheral) {
        asking.remove(p.identifier)
        if opening[p.identifier] == nil { central?.cancelPeripheralConnection(p) }
    }

    nonisolated func peripheral(_ p: CBPeripheral, didOpen channel: CBL2CAPChannel?, error: Error?) {
        MainActor.assumeIsolated {
            let id = p.identifier
            guard let cont = opening.removeValue(forKey: id) else { return }
            openPsm[id] = nil
            if let channel, error == nil {
                cont.resume(returning: StreamChannel(channel))
            } else {
                central?.cancelPeripheralConnection(p)
                cont.resume(throwing: PushNetError("Couldn't open the Bluetooth channel: \(error?.localizedDescription ?? "no answer")"))
            }
            if scanning { scan() }
        }
    }
}
