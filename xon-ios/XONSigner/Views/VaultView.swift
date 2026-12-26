import SwiftUI

/// Unlocked vault: watch-only addresses, xpub QR export, scanner entry,
/// lock / wipe controls.
struct VaultView: View {
    @EnvironmentObject var session: XonSession
    @State private var showScanner = false
    @State private var exportWallets = false
    @State private var showAbout = false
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

                    Button { exportWallets = true } label: {
                        Label("Export Watch-Only Wallet", systemImage: "qrcode")
                            .frame(maxWidth: .infinity)
                            .padding()
                            .background(XonTheme.surfaceRaised)
                            .clipShape(RoundedRectangle(cornerRadius: 12))
                    }

                    Button { showAbout = true } label: {
                        Label("About & Security", systemImage: "checkmark.shield")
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
            .sheet(isPresented: $exportWallets) { ExportWalletSheet() }
            .sheet(isPresented: $showAbout) { AboutSecurityView() }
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
            if let address {
                AddressChecksumView(address: address, compact: true)
            } else {
                Text("—").foregroundStyle(XonTheme.textSecondary)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding()
        .background(XonTheme.surface)
        .clipShape(RoundedRectangle(cornerRadius: 12))
    }
}
