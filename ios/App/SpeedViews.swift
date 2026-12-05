// Speed test through the whole active chain (the tunnel's bridge measures it, outside the traffic gate). It uses up to
// about 35 MB of the exit's traffic, which proxy providers bill, so it only runs when asked.

import ResProxyCore
import SwiftUI

struct SpeedTestView: View {
    @EnvironmentObject var model: AppModel
    @Environment(\.dismiss) private var dismiss
    @State private var running = false

    var body: some View {
        Form {
            Section {
                if running {
                    HStack(spacing: 12) {
                        ProgressView()
                        Text("Measuring through “\(model.settings.chain.name)”… about 20 seconds")
                            .foregroundStyle(.secondary)
                    }
                } else if let r = model.speed {
                    if let e = r.error { Text(e).foregroundStyle(Brand.down) }
                    HStack {
                        Stat(label: "↓ Download", value: mbit(r.downMbps))
                        Spacer()
                        Stat(label: "↑ Upload", value: mbit(r.upMbps))
                        Spacer()
                        Stat(label: "Latency", value: r.latencyMs > 0 ? "\(r.latencyMs) ms" : "—")
                    }
                    Text(verbatim: "\(r.chainName) · \(formatBytes(r.downBytes + r.upBytes)) used · " +
                         Date(timeIntervalSince1970: Double(r.at) / 1000).formatted(date: .omitted, time: .shortened))
                        .font(.caption).foregroundStyle(.secondary)
                } else {
                    Text("Not measured yet.").foregroundStyle(.secondary)
                }
                Button(model.speed == nil ? "Run the test" : "Run again") {
                    Task { running = true; await model.runSpeedTest(); running = false }
                }
                .disabled(running || !model.status.isActive || !model.isActive)
            } footer: {
                Text("Downloads up to 25 MB and uploads up to 10 MB through every hop of the chain (Cloudflare's speed test). Proxy providers count this traffic.")
            }
            if model.status.hops?.isEmpty == false {
                Section("Latency per hop") {
                    if let ms = model.status.exitPingMs { LabeledContent("Tailnet exit node", value: "\(ms) ms") }
                    if let ms = model.status.vpnPingMs { LabeledContent("VPN server", value: "\(ms) ms") }
                    if let ms = model.status.proxyPingMs { LabeledContent("Proxy (through the hops before it)", value: "\(ms) ms") }
                }
            }
        }
        .navigationTitle("Speed test")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar { ToolbarItem(placement: .confirmationAction) { Button("Done") { dismiss() } } }
    }

    private func mbit(_ v: Double) -> String { v <= 0 ? "—" : String(format: v >= 100 ? "%.0f Mbit/s" : "%.1f Mbit/s", v) }
}
