import SwiftUI

/// Unlocked vault: watch-only addresses, xpub QR export, scanner entry,
/// lock / wipe controls.
struct VaultView: View {
    @EnvironmentObject var session: XonSession
    @State private var showScanner = false
    @State private var exportXPubs = false
    @State private var confirmWipe = false

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(spacing: 16) {
                    AirGapBanner()

                    if session.isDecoy {
                        Text("DECOY VAULT")
                            .font(.caption.bold().monospaced())
                            .foregroundStyle(XonTheme.amber)
                            .padding(6)
                            .background(XonTheme.surfaceRaised)
                            .clipShape(Capsule())
                    }

                    addressCard("Ethereum", address: session.evmAddress)
                    addressCard("Bitcoin · P2WPKH", address: session.addresses?.p2wpkh)
                    addressCard("Bitcoin · Taproot", address: session.addresses?.p2tr)
                    addressCard("Solana", address: session.solanaAddress)

                    Button {
                        showScanner = true
                    } label: {
                        Label("Scan Transaction QR", systemImage: "qrcode.viewfinder")
                            .font(.headline)
                            .frame(maxWidth: .infinity)
                            .padding()
                            .background(session.watchdog.isAirGapped ? XonTheme.emerald : XonTheme.surfaceRaised)
                            .foregroundStyle(session.watchdog.isAirGapped ? .black : XonTheme.textSecondary)
                            .clipShape(RoundedRectangle(cornerRadius: 12))
                    }
                    .disabled(!session.watchdog.isAirGapped)

                    Button { exportXPubs = true } label: {
                        Label("Export Watch-Only xPubs", systemImage: "qrcode")
                            .frame(maxWidth: .infinity)
                            .padding()
                            .background(XonTheme.surfaceRaised)
                            .clipShape(RoundedRectangle(cornerRadius: 12))
                    }

                    HStack(spacing: 12) {
                        Button("Lock") { session.lock() }
                            .frame(maxWidth: .infinity).padding()
                            .background(XonTheme.surfaceRaised)
                            .clipShape(RoundedRectangle(cornerRadius: 12))
                        Button("Wipe Vault") { confirmWipe = true }
                            .frame(maxWidth: .infinity).padding()
                            .background(XonTheme.crimson.opacity(0.2))
                            .foregroundStyle(XonTheme.crimson)
                            .clipShape(RoundedRectangle(cornerRadius: 12))
                    }
                }
                .padding(16)
            }
            .background(XonTheme.obsidian)
            .navigationTitle("XON")
            .sheet(isPresented: $showScanner) { ScannerView() }
            .sheet(isPresented: $exportXPubs) { XpubExportView() }
            .confirmationDialog("Wipe vault permanently?", isPresented: $confirmWipe, titleVisibility: .visible) {
                Button("Wipe Everything", role: .destructive) { session.wipeVault() }
                Button("Cancel", role: .cancel) {}
            }
        }
    }

    private func addressCard(_ label: String, address: String?) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(label.uppercased())
                .font(.caption.monospaced())
                .foregroundStyle(XonTheme.textSecondary)
            Text(address ?? "—")
                .font(.system(.callout, design: .monospaced))
                .foregroundStyle(XonTheme.textPrimary)
                .textSelection(.enabled)
                .lineLimit(2)
                .minimumScaleFactor(0.7)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding()
        .background(XonTheme.surface)
        .clipShape(RoundedRectangle(cornerRadius: 12))
    }
}

/// Watch-only export: crypto-hdkey UR fragments for xpub/ypub/zpub/vpub.
struct XpubExportView: View {
    @EnvironmentObject var session: XonSession
    @Environment(\.dismiss) private var dismiss
    @State private var selected: FfiPubKeyType = .zpub
    @State private var fragments: [String] = []
    @State private var error: String?
    @State private var index = 0

    var body: some View {
        NavigationStack {
            VStack(spacing: 20) {
                Picker("Key type", selection: $selected) {
                    Text("zpub (SegWit)").tag(FfiPubKeyType.zpub)
                    Text("vpub (Taproot)").tag(FfiPubKeyType.vpub)
                    Text("xpub (Legacy)").tag(FfiPubKeyType.xpub)
                    Text("ypub (Nested)").tag(FfiPubKeyType.ypub)
                }
                .pickerStyle(.segmented)
                .padding(.horizontal)

                if fragments.isEmpty {
                    ProgressView().tint(XonTheme.emerald)
                        .onAppear { generate() }
                } else {
                    QRDisplayView(payload: fragments[index])
                        .frame(width: 280, height: 280)
                    Text("\(index + 1) / \(fragments.count)")
                        .font(.caption.monospaced())
                        .foregroundStyle(XonTheme.textSecondary)
                    HStack {
                        Button("Prev") { index = max(0, index - 1) }.disabled(index == 0)
                        Button("Next") { index = min(fragments.count - 1, index + 1) }
                            .disabled(index >= fragments.count - 1)
                    }
                    .buttonStyle(.bordered)
                }
                if let error { Text(error).foregroundStyle(XonTheme.crimson).font(.caption) }
                Spacer()
            }
            .padding()
            .background(XonTheme.obsidian)
            .navigationTitle("Watch-Only Export")
            .toolbar { ToolbarItem(placement: .cancellationAction) { Button("Done") { dismiss() } } }
        }
    }

    private func generate() {
        Task {
            do {
                guard let vault = session.vault else { return }
                let path: String
                switch selected {
                case .zpub: path = "m/84'/0'/0'"
                case .vpub: path = "m/86'/0'/0'"
                case .ypub: path = "m/49'/0'/0'"
                case .xpub: path = "m/44'/0'/0'"
                @unknown default: path = "m/84'/0'/0'"
                }
                let xpub = try await XonBridge.run {
                    try vault.extendedPubkey(path: path, keyType: selected)
                }
                let ed25519 = false
                let parts = try await XonBridge.run {
                    try urEncodeHdkey(xpub: xpub, ed25519: ed25519, fragmentLen: QrDensity.current.fragmentLen)
                }
                fragments = parts
                index = 0
            } catch {
                self.error = error.localizedDescription
            }
        }
    }
}
